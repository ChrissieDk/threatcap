using System.IO.Compression;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Threatwatch.Core.Data;
using Threatwatch.Core.Enums;
using Threatwatch.Ingestion.Abstractions;

namespace Threatwatch.Ingestion.Providers;

public class OsvOptions
{
    /// <summary>Every advisory modified within this many days is imported, whatever it affects.</summary>
    public int RetentionDays { get; set; } = 90;

    /// <summary>
    /// Also import advisories older than <see cref="RetentionDays"/> when they affect a package some project
    /// depends on, so a project pinned to an old release is still matched against old CVEs. The database
    /// stays bounded: it holds the recent window plus the history of tracked packages, never the whole archive.
    /// </summary>
    public bool FullHistory { get; set; } = true;

    /// <summary>
    /// After projects add packages that were not covered before, the history pass runs again, but no more
    /// often than this.
    /// </summary>
    public int HistoryRefreshHours { get; set; } = 6;

    /// <summary>
    /// Regular syncs read OSV's small <c>modified_id.csv</c> (newest first) and fetch only the records that changed
    /// since the last run, instead of downloading each ecosystem's whole archive. When more than this many records
    /// changed, or anything goes wrong, the archive is used instead.
    /// </summary>
    public int IncrementalMaxRecords { get; set; } = 4000;

    /// <summary>
    /// Directory for the downloaded archives (they are several hundred MB). Point it at a disk volume: the
    /// container's /tmp is RAM-backed. Defaults to the system temp directory.
    /// </summary>
    public string? WorkDir { get; set; }

    /// <summary>
    /// GCS prefixes under gs://osv-vulnerabilities. Rust advisories are published as
    /// <c>crates.io</c>, which <see cref="Normalization.PackageNameNormalizer"/> maps to the Cargo ecosystem.
    /// </summary>
    public string[] Ecosystems { get; set; } = ["npm", "NuGet", "PyPI", "Maven", "crates.io", "Go"];
}

/// <summary>
/// Synchronizes OSV.dev records via the official public data-export bucket
/// (gs://osv-vulnerabilities, served over HTTPS by GCS). Each run downloads the
/// per-ecosystem <c>{ecosystem}/all.zip</c> archive — one request containing every
/// record as an individual JSON entry — and upserts the records whose
/// <c>modified</c> timestamp is inside the retention window (default 90 days) and
/// newer than the stored watermark. Ecosystems are processed in parallel with a
/// bounded degree of parallelism; each parallel branch runs in its own DI scope
/// because EF Core contexts are not thread-safe. If the archive download fails for
/// an ecosystem, that ecosystem alone falls back to listing bucket objects and
/// downloading each changed record individually.
///
/// Records can also be ingested from a local directory via <see cref="OsvBackfillService"/>
/// (env OSV_BACKFILL_DIR), which is the same JSON format.
/// </summary>
public class OsvDataSource(
    HttpClient httpClient,
    IOptions<OsvOptions> options,
    IServiceScopeFactory scopeFactory,
    ILogger<OsvDataSource> logger) : ISecurityDataSource
{
    private const string BucketObjectUrl = "/osv-vulnerabilities/";
    private const string BucketListUrl = "/storage/v1/b/osv-vulnerabilities/o";
    private const int ProgressInterval = 500;
    private const int MaxParallelEcosystems = 3;
    private static readonly char[] UnsafeIdChars = ['/', '\\', '?', '#', ' ', '%'];

    /// <summary>
    /// Escape each path segment. Encoding the whole object name would turn
    /// <c>npm/GHSA-….json</c> into <c>npm%2FGHSA-….json</c>, which GCS does not serve.
    /// </summary>
    private static string ObjectUrl(string objectName)
    {
        var encoded = string.Join('/',
            objectName.Split('/', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(Uri.EscapeDataString));
        return BucketObjectUrl + encoded;
    }

    public string Name => "osv";
    public IngestionSource Source => IngestionSource.Osv;
    public TimeSpan Interval => TimeSpan.FromHours(1);

    /// <summary>
    /// Marker "{hash of tracked packages}|{completed at}" written when a history pass finished for that set
    /// of packages. A different set triggers another pass.
    /// </summary>
    public const string HistorySettingKey = "osv.history.v2";

    public async Task<IngestionResult> SyncAsync(IServiceScope scope, CancellationToken ct)
    {
        var db = scope.ServiceProvider.GetRequiredService<ThreatwatchDbContext>();

        var state = await IngestionStateHelper.GetOrCreateAsync(db, Source, ct);
        var now = DateTimeOffset.UtcNow;
        var cutoff = now.AddDays(-Math.Max(1, options.Value.RetentionDays));
        var storedWatermark = state.WatermarkParsed();
        var fullHistory = options.Value.FullHistory;

        TrackedPackages? tracked = null;
        var historyPass = false;
        string? trackedHash = null;
        if (fullHistory)
        {
            tracked = await TrackedPackages.LoadAsync(db, ct);
            trackedHash = tracked.Hash;
            var marker = await db.AppSettings.AsNoTracking().FirstOrDefaultAsync(s => s.Key == HistorySettingKey, ct);
            historyPass = HistoryDue(marker?.ProtectedValue, trackedHash, now, options.Value.HistoryRefreshHours);
        }

        // A history pass re-reads each archive from the start; upserts are idempotent. Otherwise only
        // what changed since the last run is read, and never further back than the retention window.
        var watermark = historyPass
            ? DateTimeOffset.MinValue
            : storedWatermark is { } stored && stored >= cutoff ? stored : cutoff;

        using var semaphore = new SemaphoreSlim(MaxParallelEcosystems);
        var branches = options.Value.Ecosystems.Select(async ecosystem =>
        {
            await semaphore.WaitAsync(ct);
            try
            {
                return await SyncEcosystemAsync(ecosystem, watermark, cutoff, historyPass, tracked, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "OSV sync: ecosystem {Ecosystem} failed; continuing with the others.", ecosystem);
                return new EcosystemResult(0, 0, watermark, Degraded: true);
            }
            finally
            {
                semaphore.Release();
            }
        });

        var results = await Task.WhenAll(branches);
        var processed = results.Sum(r => r.Processed);
        var skipped = results.Sum(r => r.Skipped);
        var maxSeen = results.Select(r => r.MaxSeen).DefaultIfEmpty(watermark).Max();

        logger.LogInformation(
            "OSV sync processed {Count} records, skipped {Skipped} outside the retention window or older than the watermark (watermark {Watermark}).",
            processed, skipped, maxSeen);

        if (historyPass)
        {
            var degraded = results.Count(r => r.Degraded);
            if (degraded > 0)
            {
                // Keep the watermark where it was so the next run repeats the history pass.
                logger.LogWarning("OSV history pass incomplete ({Failed} ecosystems failed or fell back); will retry.", degraded);
                return IngestionResult.Success(processed, state.Watermark);
            }

            await SaveHistoryMarkerAsync(db, trackedHash!, now, ct);
            logger.LogInformation("OSV history pass complete for {Count} tracked packages.", tracked!.Count);
            if (storedWatermark is { } prior && prior > maxSeen) maxSeen = prior;
        }

        return IngestionResult.Success(processed, maxSeen.ToString("O"));
    }

    private async Task<EcosystemResult> SyncEcosystemAsync(
        string ecosystem, DateTimeOffset watermark, DateTimeOffset cutoff, bool historyPass,
        TrackedPackages? tracked, CancellationToken ct)
    {
        // Each parallel branch resolves its own scoped services; the incoming scope
        // (and its DbContext) is not safe to share across worker threads.
        await using var branchScope = scopeFactory.CreateAsyncScope();
        var upserter = branchScope.ServiceProvider.GetRequiredService<VulnerabilityUpserter>();

        if (!historyPass)
        {
            // The cheap path: a few KB of index plus the handful of records that changed.
            var incremental = await TrySyncIncrementalAsync(ecosystem, watermark, cutoff, upserter, ct);
            if (incremental is { } done) return done;
        }

        logger.LogInformation(
            "OSV sync: downloading {Ecosystem}/all.zip modified after {Watermark}.", ecosystem, watermark);

        var zipPath = await DownloadAllZipAsync(ecosystem, ct);
        if (zipPath is not null)
        {
            try
            {
                return await ProcessAllZipAsync(ecosystem, zipPath, watermark, cutoff, historyPass ? tracked : null, upserter, ct);
            }
            catch (InvalidDataException ex)
            {
                logger.LogWarning(ex, "OSV sync: {Ecosystem}/all.zip is corrupt; falling back to listing.", ecosystem);
            }
            finally
            {
                TryDeleteTempFile(zipPath);
            }
        }

        logger.LogWarning(
            "OSV sync: {Ecosystem}/all.zip unavailable; falling back to object listing.", ecosystem);
        // Listing downloads one object per record, which is only sensible for the recent window. A history
        // pass cannot be completed this way, so mark the result degraded and let the next run retry it.
        var listed = await SyncEcosystemByListingAsync(
            ecosystem, historyPass ? cutoff : watermark, cutoff, upserter, ct);
        return listed with { Degraded = historyPass };
    }

    /// <summary>
    /// Incremental sync from <c>{ecosystem}/modified_id.csv</c>, one "timestamp,id" line per record, newest first.
    /// Reading stops at the first line at or before the watermark, so an hour with no changes costs a few KB.
    /// Returns null when the index is unavailable, too many records changed, or any fetch failed, so the caller
    /// falls back to the full archive and no change is ever skipped.
    /// </summary>
    private async Task<EcosystemResult?> TrySyncIncrementalAsync(
        string ecosystem, DateTimeOffset watermark, DateTimeOffset cutoff, VulnerabilityUpserter upserter, CancellationToken ct)
    {
        try
        {
            var changed = await ReadModifiedIndexAsync(ecosystem, watermark, ct);
            if (changed is null) return null;

            int processed = 0, skipped = 0;
            var maxSeen = watermark;
            foreach (var chunk in changed.Chunk(16))
            {
                var records = await Task.WhenAll(chunk.Select(item => FetchRecordAsync(ecosystem, item.Id, ct)));
                for (var i = 0; i < chunk.Length; i++)
                {
                    var record = records[i];
                    if (record is not null && ShouldImport(record, cutoff, tracked: null))
                    {
                        try
                        {
                            await upserter.UpsertOsvRecordAsync(record, ct);
                            processed++;
                        }
                        catch (Exception ex) when (ex is not OperationCanceledException)
                        {
                            logger.LogWarning(ex, "Failed to ingest OSV record {Id}; continuing.", chunk[i].Id);
                        }
                    }
                    else
                    {
                        skipped++;
                    }

                    if (chunk[i].Modified > maxSeen) maxSeen = chunk[i].Modified;
                }
            }

            logger.LogInformation(
                "OSV sync: {Ecosystem} incremental, {Changed} changed since {Watermark}, {Processed} imported.",
                ecosystem, changed.Count, watermark, processed);
            return new EcosystemResult(processed, skipped, maxSeen);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogInformation(ex, "OSV sync: incremental read of {Ecosystem} failed; using the full archive.", ecosystem);
            return null;
        }
    }

    private async Task<List<(string Id, DateTimeOffset Modified)>?> ReadModifiedIndexAsync(
        string ecosystem, DateTimeOffset watermark, CancellationToken ct)
    {
        using var response = await httpClient.GetAsync(
            BucketObjectUrl + Uri.EscapeDataString(ecosystem) + "/modified_id.csv", HttpCompletionOption.ResponseHeadersRead, ct);
        if (!response.IsSuccessStatusCode) return null;

        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        using var reader = new StreamReader(stream);
        var changed = new List<(string, DateTimeOffset)>();
        while (await reader.ReadLineAsync(ct) is { } line)
        {
            var comma = line.IndexOf(',');
            if (comma <= 0) continue;
            if (ParseIndexTimestamp(line[..comma]) is not { } modified) return null;   // not the format we know
            if (modified <= watermark) break;                                           // newest first: the rest is old

            var id = line[(comma + 1)..].Trim();
            // The id becomes part of a URL path, so anything that is not a plain file name is refused.
            if (id.Length is 0 or > 200 || id.IndexOfAny(UnsafeIdChars) >= 0 || id.Contains("..")) continue;

            changed.Add((id, modified));
            if (changed.Count > options.Value.IncrementalMaxRecords) return null;
        }

        return changed;
    }

    /// <summary>OSV timestamps carry nanoseconds; .NET parses up to 7 fractional digits, so the rest is dropped.</summary>
    public static DateTimeOffset? ParseIndexTimestamp(string value)
    {
        var dot = value.IndexOf('.');
        if (dot >= 0)
        {
            var end = dot + 1;
            while (end < value.Length && char.IsDigit(value[end])) end++;
            if (end - dot - 1 > 7) value = value[..(dot + 8)] + value[end..];
        }

        return OsvRecord.ParseRfc3339(value);
    }

    /// <summary>The record, or null when OSV no longer has it. Any other failure throws and triggers the fallback.</summary>
    private async Task<OsvRecord?> FetchRecordAsync(string ecosystem, string id, CancellationToken ct)
    {
        using var response = await httpClient.GetAsync(ObjectUrl($"{ecosystem}/{id}.json"), ct);
        if (response.StatusCode == HttpStatusCode.NotFound) return null;
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<OsvRecord>(ct);
    }

    /// <summary>Stream the archive to a work file; ZipArchive requires a seekable stream.</summary>
    private async Task<string?> DownloadAllZipAsync(string ecosystem, CancellationToken ct)
    {
        var tempPath = NewWorkFilePath();
        try
        {
            using var response = await httpClient.GetAsync(
                BucketObjectUrl + Uri.EscapeDataString(ecosystem) + "/all.zip",
                HttpCompletionOption.ResponseHeadersRead, ct);
            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                return null;
            }

            response.EnsureSuccessStatusCode();
            if (!HasRoomFor(tempPath, response.Content.Headers.ContentLength))
            {
                logger.LogWarning(
                    "OSV sync: not enough free disk space in {Dir} for {Ecosystem}/all.zip ({Bytes} bytes); skipping it this run.",
                    Path.GetDirectoryName(tempPath), ecosystem, response.Content.Headers.ContentLength);
                TryDeleteTempFile(tempPath);
                throw new InsufficientDiskSpaceException();
            }

            await using (var file = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true))
            {
                await response.Content.CopyToAsync(file, ct);
            }

            return tempPath;
        }
        catch (InsufficientDiskSpaceException)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "OSV sync: failed to download {Ecosystem}/all.zip.", ecosystem);
            TryDeleteTempFile(tempPath);
            return null;
        }
    }

    private string NewWorkFilePath()
    {
        var dir = string.IsNullOrWhiteSpace(options.Value.WorkDir) ? Path.GetTempPath() : options.Value.WorkDir;
        Directory.CreateDirectory(dir);
        // Archives left behind by a crashed run would otherwise fill the volume.
        foreach (var stale in Directory.EnumerateFiles(dir, "osv-*.zip"))
        {
            try
            {
                if (File.GetLastWriteTimeUtc(stale) < DateTime.UtcNow.AddHours(-3)) File.Delete(stale);
            }
            catch (IOException)
            {
            }
        }

        return Path.Combine(dir, $"osv-{Guid.NewGuid():N}.zip");
    }

    /// <summary>The archive is stored once on disk and read once, so require twice its size to be free.</summary>
    private static bool HasRoomFor(string path, long? length)
    {
        if (length is not { } size) return true;
        try
        {
            var root = Path.GetPathRoot(Path.GetFullPath(path));
            return root is null || new DriveInfo(root).AvailableFreeSpace > size * 2;
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    private async Task<EcosystemResult> ProcessAllZipAsync(
        string ecosystem, string zipPath, DateTimeOffset watermark, DateTimeOffset cutoff, TrackedPackages? tracked,
        VulnerabilityUpserter upserter, CancellationToken ct)
    {
        var processed = 0;
        var skipped = 0;
        var maxSeen = watermark;

        await using var file = new FileStream(zipPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var archive = new ZipArchive(file, ZipArchiveMode.Read);

        logger.LogInformation(
            "OSV sync: {Ecosystem} archive has {Count} entries.", ecosystem, archive.Entries.Count);

        foreach (var entry in archive.Entries)
        {
            ct.ThrowIfCancellationRequested();
            if (entry.Length == 0 || !entry.FullName.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            try
            {
                await using var entryStream = entry.Open();
                var record = await JsonSerializer.DeserializeAsync<OsvRecord>(entryStream, cancellationToken: ct);
                if (record is null)
                {
                    continue;
                }

                // Zip entries don't carry per-object GCS "updated" metadata, so the
                // record's own "modified" timestamp is the only watermark signal.
                var modified = record.ModifiedParsed;
                if (modified is not { } seen || seen <= watermark)
                {
                    skipped++;
                    continue;
                }

                if (!ShouldImport(record, cutoff, tracked))
                {
                    skipped++;
                    continue;
                }

                await upserter.UpsertOsvRecordAsync(record, ct);
                processed++;
                if (seen > maxSeen)
                {
                    maxSeen = seen;
                }

                if (processed % ProgressInterval == 0)
                {
                    logger.LogInformation("OSV sync imported {Count} records so far.", processed);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Failed to ingest OSV archive entry {Name}; continuing.", entry.FullName);
            }
        }

        return new EcosystemResult(processed, skipped, maxSeen);
    }

    private async Task<EcosystemResult> SyncEcosystemByListingAsync(
        string ecosystem, DateTimeOffset watermark, DateTimeOffset cutoff,
        VulnerabilityUpserter upserter, CancellationToken ct)
    {
        var processed = 0;
        var skipped = 0;
        var maxSeen = watermark;

        var changed = await ListChangedRecordsAsync(ecosystem, watermark, ct);
        logger.LogInformation(
            "OSV sync: {Ecosystem} has {Count} objects in the retention window.", ecosystem, changed.Count);

        foreach (var obj in changed)
        {
            ct.ThrowIfCancellationRequested();
            if (DateTimeOffset.TryParse(obj.Updated, out var updated) && updated > maxSeen)
            {
                maxSeen = updated;
            }

            try
            {
                var record = await httpClient.GetFromJsonAsync<OsvRecord>(ObjectUrl(obj.Name), ct);
                if (record is null)
                {
                    continue;
                }

                if (!ShouldImport(record, cutoff, tracked: null))
                {
                    skipped++;
                    continue;
                }

                await upserter.UpsertOsvRecordAsync(record, ct);
                processed++;
                if (processed % ProgressInterval == 0)
                {
                    logger.LogInformation("OSV sync imported {Count} records so far.", processed);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "Failed to ingest OSV record {Name}; continuing.", obj.Name);
            }
        }

        return new EcosystemResult(processed, skipped, maxSeen);
    }

    /// <summary>Recent records always; older ones only when they affect a package a project depends on.</summary>
    public static bool ShouldImport(OsvRecord record, DateTimeOffset cutoff, TrackedPackages? tracked)
    {
        var activity = record.ModifiedParsed ?? record.PublishedParsed;
        if (activity is not null && activity >= cutoff) return true;
        return tracked is not null && tracked.AffectedBy(record);
    }

    public static bool HistoryDue(string? marker, string trackedHash, DateTimeOffset now, int refreshHours)
    {
        if (string.IsNullOrEmpty(marker)) return true;
        var parts = marker.Split('|', 2);
        if (parts[0] == trackedHash) return false;
        // The set of tracked packages changed (new project or new dependencies): catch up, but not on every hourly run.
        return parts.Length != 2
            || !DateTimeOffset.TryParse(parts[1], null, System.Globalization.DateTimeStyles.RoundtripKind, out var at)
            || now - at >= TimeSpan.FromHours(Math.Max(0, refreshHours));
    }

    private static async Task SaveHistoryMarkerAsync(ThreatwatchDbContext db, string hash, DateTimeOffset now, CancellationToken ct)
    {
        var value = $"{hash}|{now:O}";
        var row = await db.AppSettings.FirstOrDefaultAsync(s => s.Key == HistorySettingKey, ct);
        if (row is null)
        {
            db.AppSettings.Add(new Core.Entities.AppSetting { Key = HistorySettingKey, ProtectedValue = value, UpdatedAt = now });
        }
        else
        {
            row.ProtectedValue = value;
            row.UpdatedAt = now;
        }

        await db.SaveChangesAsync(ct);
    }

    private static void TryDeleteTempFile(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (IOException)
        {
            // Best-effort cleanup; the OS reclaims temp files eventually.
        }
    }

    private async Task<List<GcsObject>> ListChangedRecordsAsync(
        string ecosystem, DateTimeOffset watermark, CancellationToken ct)
    {
        var result = new List<GcsObject>();
        string? pageToken = null;
        var pages = 0;

        do
        {
            ct.ThrowIfCancellationRequested();

            var url = BucketListUrl
                + $"?prefix={Uri.EscapeDataString(ecosystem + "/")}"
                + "&fields=items(name,updated),nextPageToken"
                + "&pageSize=1000"
                + (pageToken is not null ? $"&pageToken={Uri.EscapeDataString(pageToken)}" : string.Empty);

            var listing = await httpClient.GetFromJsonAsync<GcsListing>(url, ct);
            if (listing?.Items is null)
            {
                break;
            }

            pages++;
            foreach (var item in listing.Items)
            {
                if (item.Name.EndsWith("/all.zip", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (DateTimeOffset.TryParse(item.Updated, out var updated) && updated > watermark)
                {
                    result.Add(item);
                }
            }

            if (pages % 10 == 0)
            {
                logger.LogInformation(
                    "OSV sync: listed {Pages} {Ecosystem} pages, {Changed} objects newer than the watermark.",
                    pages, ecosystem, result.Count);
            }

            pageToken = listing.NextPageToken;
        }
        while (!string.IsNullOrEmpty(pageToken));

        return result;
    }

    private readonly record struct EcosystemResult(int Processed, int Skipped, DateTimeOffset MaxSeen, bool Degraded = false);
}

internal sealed class InsufficientDiskSpaceException()
    : IOException("Not enough free disk space for the OSV archive.");

public sealed class GcsListing
{
    [JsonPropertyName("items")] public List<GcsObject>? Items { get; set; }
    [JsonPropertyName("nextPageToken")] public string? NextPageToken { get; set; }
}

public sealed class GcsObject
{
    [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;
    [JsonPropertyName("updated")] public string? Updated { get; set; }
}

public static class IngestionStateHelper
{
    public static DateTimeOffset? WatermarkParsed(this Core.Entities.IngestionState state)
        => DateTimeOffset.TryParse(state.Watermark, out var dto) ? dto : null;

    public static async Task<Core.Entities.IngestionState> GetOrCreateAsync(
        ThreatwatchDbContext db, IngestionSource source, CancellationToken ct)
    {
        var state = await db.IngestionStates.FirstOrDefaultAsync(s => s.Source == source, ct);
        if (state is null)
        {
            state = new Core.Entities.IngestionState
            {
                Id = Guid.NewGuid(),
                Source = source,
            };
            db.IngestionStates.Add(state);
            await db.SaveChangesAsync(ct);
        }

        return state;
    }
}

/// <summary>The (ecosystem, normalized name) pairs that at least one project depends on.</summary>
public sealed class TrackedPackages
{
    private readonly HashSet<(Ecosystem, string)> _set;

    private TrackedPackages(HashSet<(Ecosystem, string)> set, string hash)
    {
        _set = set;
        Hash = hash;
    }

    public int Count => _set.Count;

    /// <summary>Stable fingerprint of the set, so a change in tracked packages can be detected.</summary>
    public string Hash { get; }

    public static async Task<TrackedPackages> LoadAsync(ThreatwatchDbContext db, CancellationToken ct)
    {
        var rows = await db.ProjectDependencies.AsNoTracking()
            .Select(d => new { d.Ecosystem, d.Name }).Distinct().ToListAsync(ct);
        return From(rows.Select(r => (r.Ecosystem, r.Name)));
    }

    public static TrackedPackages From(IEnumerable<(Ecosystem Ecosystem, string Name)> packages)
    {
        var set = packages.ToHashSet();
        var lines = set.Select(p => $"{(int)p.Item1}:{p.Item2}").OrderBy(l => l, StringComparer.Ordinal);
        var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes(string.Join('\n', lines))));
        return new TrackedPackages(set, hash);
    }

    public bool AffectedBy(OsvRecord record) =>
        record.Affected?.Any(a =>
            !string.IsNullOrWhiteSpace(a.Package?.Name)
            && _set.Contains((Normalization.PackageNameNormalizer.MapEcosystem(a.Package.Ecosystem),
                Normalization.PackageNameNormalizer.Normalize(a.Package.Name)))) == true;
}
