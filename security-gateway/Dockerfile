# Multi-stage production Dockerfile for Triminds Security Gateway
# Hardened non-root runtime with container-aware JVM ergonomics
FROM eclipse-temurin:21-jre-jammy AS runtime

# Security: Dedicated unprivileged non-root user (UID 10001)
RUN groupadd -r -g 10001 triminds && \
    useradd -r -g triminds -u 10001 -m -d /home/triminds -s /sbin/nologin triminds

WORKDIR /app

# Copy artifact produced by Maven
ARG JAR_FILE=target/security-gateway-*.jar
COPY ${JAR_FILE} app.jar

RUN chown -R triminds:triminds /app && \
    chmod 400 /app/app.jar

USER 10001:10001

# Production JVM flags: container memory awareness, exit on OOM, G1GC, preview features
ENV JAVA_OPTS="-XX:+UseContainerSupport \
               -XX:MaxRAMPercentage=75.0 \
               -XX:+ExitOnOutOfMemoryError \
               -XX:+UseG1GC \
               -Djava.security.egd=file:/dev/./urandom \
               --enable-preview"

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=3 \
  CMD wget --quiet --tries=1 --spider http://localhost:8080/actuator/health || exit 1

ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -jar /app/app.jar"]
