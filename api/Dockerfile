FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY Threatwatch.sln Directory.Build.props ./
COPY src/Threatwatch.Core/*.csproj src/Threatwatch.Core/
COPY src/Threatwatch.Ingestion/*.csproj src/Threatwatch.Ingestion/
COPY src/Threatwatch.Api/*.csproj src/Threatwatch.Api/
COPY tests/Threatwatch.Tests/*.csproj tests/Threatwatch.Tests/
RUN dotnet restore src/Threatwatch.Api/Threatwatch.Api.csproj
COPY src/ src/
RUN dotnet publish src/Threatwatch.Api/Threatwatch.Api.csproj -c Release -o /app --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:11.0
WORKDIR /app
COPY --from=build /app .
# Data Protection keys live in /app/data-protection-keys (mounted as a volume); the image's non-root user owns it.
# OSV archives (several hundred MB each) are unpacked in /app/osv-work, also a volume, so they land on disk instead of RAM-backed /tmp.
RUN mkdir -p /app/data-protection-keys /app/osv-work && chown -R $APP_UID /app/data-protection-keys /app/osv-work
USER $APP_UID
ENV ASPNETCORE_URLS=http://+:5080 \
    ASPNETCORE_ENVIRONMENT=Production \
    DOTNET_gcServer=0
EXPOSE 5080
ENTRYPOINT ["dotnet", "Threatwatch.Api.dll"]
