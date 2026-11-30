# DISPOSABLE PRIVATE RPC DRIVER ONLY. Production Keycloak image never includes this artifact.
FROM gradle:8.14.3-jdk21@sha256:21bd311ed01360c189b8870c6b6e988199ff10f72d445d02fb39d3cff9da91d7 AS driver-build
USER root
WORKDIR /workspace
COPY settings.gradle build.gradle gradlew ./
COPY gradle/wrapper/ ./gradle/wrapper/
COPY platform-runtime/build.gradle ./platform-runtime/
COPY platform-runtime/src/main/ ./platform-runtime/src/main/
COPY rpc-contracts/ ./rpc-contracts/
COPY sso-service/provider/rpc-acceptance/build.gradle sso-service/provider/rpc-acceptance/settings.gradle sso-service/provider/rpc-acceptance/Dockerfile ./sso-service/provider/rpc-acceptance/
COPY sso-service/provider/rpc-acceptance/src/ ./sso-service/provider/rpc-acceptance/src/
# The immutable builder already supplies this exact distribution; do not fetch it again through the wrapper.
RUN gradle --version | grep -Fx 'Gradle 8.14.3' \
    && gradle -p sso-service/provider/rpc-acceptance --no-daemon --max-workers=1 check installDist \
    && mkdir /driver-provenance \
    && find sso-service/provider/rpc-acceptance/build/install/armoney-sso-rpc-acceptance -type f -print0 | sort -z | xargs -0 sha256sum > /driver-provenance/artifacts.sha256 \
    && find settings.gradle build.gradle gradlew gradle/wrapper platform-runtime/build.gradle platform-runtime/src/main rpc-contracts sso-service/provider/rpc-acceptance/src sso-service/provider/rpc-acceptance/build.gradle sso-service/provider/rpc-acceptance/settings.gradle sso-service/provider/rpc-acceptance/Dockerfile -type d \( -name build -o -name .gradle \) -prune -o -type f -print0 | sort -z | xargs -0 sha256sum > /driver-provenance/source.sha256
FROM gradle:8.14.3-jdk21@sha256:21bd311ed01360c189b8870c6b6e988199ff10f72d445d02fb39d3cff9da91d7
COPY --from=driver-build --chown=gradle:gradle /workspace/sso-service/provider/rpc-acceptance/build/install/armoney-sso-rpc-acceptance/ /opt/rpc-driver/
COPY --from=driver-build --chown=gradle:gradle /driver-provenance/ /opt/rpc-driver/provenance/
USER gradle
LABEL com.armoney.artifact.scope="disposable-sso-rpc-acceptance-only"
WORKDIR /tmp
ENTRYPOINT ["/opt/rpc-driver/bin/armoney-sso-rpc-acceptance"]
# Configuration, CA and leaf stores are injected into private tmpfs by the root custody runner.
