# syntax=docker/dockerfile:1
# The digests pin the exact base images. Dependabot opens a pull request when there is a newer one.
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:10.0-noble@sha256:20ea3ff66cb468380b277c332b64cf816a385e44179a11f43fbd9385de4b0f60 AS build
ARG VERSION=0.1.0
WORKDIR /source
COPY . .
# Without an app host the output is the same for every processor type.
RUN dotnet publish src/EZCloudMap.Cli --configuration Release --output /app \
    -p:UseAppHost=false -p:Version=$VERSION

# This base has no shell and no package manager, and it runs as a user without rights.
FROM mcr.microsoft.com/dotnet/runtime:10.0-noble-chiseled@sha256:4b36d20ce5c8478d4510d9c122decdbc449b9265784cf0c5d2f7955aefead3d0
WORKDIR /app
COPY --from=build /app .
COPY LICENSE .
# The diagnostics socket needs a writable disk, and this image should run without one.
ENV DOTNET_EnableDiagnostics=0
USER $APP_UID
ENTRYPOINT ["dotnet", "/app/ezcloudmap.dll"]
CMD ["monitor"]
