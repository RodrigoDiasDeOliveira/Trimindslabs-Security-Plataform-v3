# Local Docker Compose stack

The root `docker-compose.yml` is intended for local development and integration testing, not production deployment. Published ports bind to `127.0.0.1` so the stack is not exposed to other hosts by default. Services still communicate over the Compose network.

## Start the stack

1. Copy `compose.env.example` to `.env.compose`.
2. Set `POSTGRES_PASSWORD` and `REDIS_PASSWORD` to different, strong values. Compose fails fast if either is unset or empty.
3. Build and start the services:

   ```sh
   docker compose --env-file .env.compose up --build
   ```

The services are available on the host through their published localhost ports. Keep `.env.compose` private; it is ignored by Git.

This local setup does not provide production network controls, TLS termination, authenticated Kafka, or an authenticated OPA API. Production deployment requires those controls and a dedicated secrets-management process.
