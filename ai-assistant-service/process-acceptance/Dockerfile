# Test-only image. Build from the repository root; never select for normal runtime.
FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:e70cdb7f80b0348f5cb85f19a8f670fca061f033d57eed12fa003d58b0e06317 AS build
WORKDIR /source
COPY ai-assistant-service/Assistant.csproj ai-assistant-service/
COPY ai-assistant-service/process-acceptance/Assistant.ProcessFixture.csproj ai-assistant-service/process-acceptance/
COPY rpc-contracts/assistant/src/main/proto rpc-contracts/assistant/src/main/proto
COPY rpc-contracts/gateway/src/main/proto rpc-contracts/gateway/src/main/proto
RUN dotnet restore ai-assistant-service/process-acceptance/Assistant.ProcessFixture.csproj
COPY ai-assistant-service/Domain ai-assistant-service/Domain
COPY ai-assistant-service/Application ai-assistant-service/Application
COPY ai-assistant-service/Adapters ai-assistant-service/Adapters
COPY ai-assistant-service/Program.cs ai-assistant-service/
COPY ai-assistant-service/migrations ai-assistant-service/migrations
COPY ai-assistant-service/process-acceptance/Program.cs ai-assistant-service/process-acceptance/
RUN dotnet publish ai-assistant-service/process-acceptance/Assistant.ProcessFixture.csproj -c Release --no-restore -o /fixture
FROM mcr.microsoft.com/dotnet/aspnet:10.0@sha256:222759b391a1aaf241166672c8f99b2d4ada452e7b5319f3c6e8f265a37b5ad4
LABEL org.armoney.fixture="assistant-rpc-synthetic-provider-only"
ARG CI_SOURCE_REVISION
ARG CI_SOURCE_ARCHIVE_SHA256
LABEL org.armoney.fixture.source-revision=$CI_SOURCE_REVISION
LABEL org.armoney.fixture.source-archive-sha256=$CI_SOURCE_ARCHIVE_SHA256
WORKDIR /fixture
COPY --from=build /fixture ./
USER $APP_UID
ENV ASPNETCORE_URLS=http://+:8080
EXPOSE 8080 9090
ENTRYPOINT ["dotnet", "Assistant.ProcessFixture.dll"]
