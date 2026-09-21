# Multi-stage production Dockerfile for Triminds Security Access Control Service
FROM eclipse-temurin:21-jre-jammy AS runtime

RUN groupadd -r -g 10001 triminds && \
    useradd -r -g triminds -u 10001 -m -d /home/triminds -s /sbin/nologin triminds

WORKDIR /app

ARG JAR_FILE=target/security-access-control-*.jar
COPY ${JAR_FILE} app.jar

RUN chown -R triminds:triminds /app && \
    chmod 400 /app/app.jar

USER 10001:10001

ENV JAVA_OPTS="-XX:+UseContainerSupport \
               -XX:MaxRAMPercentage=75.0 \
               -XX:+ExitOnOutOfMemoryError \
               -XX:+UseG1GC \
               -Djava.security.egd=file:/dev/./urandom \
               --enable-preview"

EXPOSE 8083

HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=3 \
  CMD wget --quiet --tries=1 --spider http://localhost:8083/actuator/health || exit 1

ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -jar /app/app.jar"]
