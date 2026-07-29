# ⚠️ VULNERABILITY: Multi-stage build with known-vulnerable base image
# Detectable by: AccuKnox CWPP / ASPM

# ─── Stage 1: Build ──────────────────────────────────────────────
FROM node:20-slim AS builder

WORKDIR /app

# Vulnerability: No package verification
COPY package*.json ./
RUN npm install --production

# ─── Stage 2: Runtime ────────────────────────────────────────────
# ⚠️ VULNERABILITY: Using 'latest' tag (non-pinned version)
FROM node:20-slim

# ⚠️ VULNERABILITY: Container runs as root (security best practice violation)
# Detectable by: AccuKnox KSPM / CWPP
USER root

# ⚠️ VULNERABILITY: Unnecessary packages installed (increases attack surface)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    wget \
    netcat-openbsd \
    iputils-ping \
    procps \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy from builder stage
COPY --from=builder /app/node_modules ./node_modules

# ⚠️ VULNERABILITY: Leaked credentials baked into image layer
# Detectable by: AccuKnox ASPM (Container Image Scanning)
COPY src/config/credentials.js ./src/config/credentials.js
COPY src/secrets/ ./src/secrets/

# Copy application code
COPY src/ ./src/
COPY package*.json ./

# ⚠️ VULNERABILITY: Hardcoded environment variables in image
# These values end up in the image layers and are extractable
ENV NODE_ENV=production
ENV JWT_SECRET=secbox-jwt-secret-key-2024
ENV AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
ENV AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY

# ⚠️ VULNERABILITY: Exposed port without explicit need
EXPOSE 3000
EXPOSE 9229

# Create data directory for SQLite
RUN mkdir -p /app/data && chmod 777 /app/data

# ⚠️ VULNERABILITY: Running as root
USER root

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD curl -f http://localhost:3000/api/health || exit 1

CMD ["node", "src/server.js"]
