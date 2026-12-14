# Vault verifier image for Cloud Run (or any container host).
# Build: docker build -t vault-verifier server/      Run: docker run -p 8080:8080 --env-file keys.env vault-verifier
FROM eclipse-temurin:21-jdk AS build
WORKDIR /src
COPY gradlew settings.gradle.kts build.gradle.kts ./
COPY gradle gradle
RUN ./gradlew --no-daemon -q help          # downloads Gradle once (cached layer)
COPY src src
RUN ./gradlew --no-daemon -q test installDist

# Small image with no shell or package manager; runs as a non-root user.
FROM gcr.io/distroless/java21-debian12:nonroot
COPY --from=build /src/build/install/vault-verifier/lib /app/lib
ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-cp", "/app/lib/*", "com.securevault.verifier.MainKt"]
