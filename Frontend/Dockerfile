# ==============================================================================
# ZeroPhish Frontend — Hardened Multi-Stage Production Dockerfile
# ==============================================================================

FROM node:24-slim AS deps
WORKDIR /workspace
RUN corepack enable && corepack prepare pnpm@11.20.0 --activate
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY Frontend/package.json ./Frontend/package.json
RUN pnpm install --frozen-lockfile

FROM node:24-slim AS builder
WORKDIR /workspace
RUN corepack enable && corepack prepare pnpm@11.20.0 --activate
COPY --from=deps /workspace/node_modules ./node_modules
COPY --from=deps /workspace/Frontend/node_modules ./Frontend/node_modules
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY Frontend ./Frontend
WORKDIR /workspace/Frontend
ARG NEXT_PUBLIC_GATEWAY_URL=http://localhost:8001
ARG NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=""
ENV NEXT_PUBLIC_GATEWAY_URL=${NEXT_PUBLIC_GATEWAY_URL}
ENV NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=${NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY}
ENV NEXT_TELEMETRY_DISABLED=1
RUN pnpm build

FROM node:24-trixie-slim AS runner
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    HOSTNAME=0.0.0.0

RUN groupadd -g 10001 appgroup && \
    useradd -u 10001 -g appgroup -s /bin/bash -m appuser && \
    rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
           /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack

COPY --from=builder --chown=appuser:appgroup /workspace/Frontend/public ./public
COPY --from=builder --chown=appuser:appgroup /workspace/Frontend/.next/standalone ./
COPY --from=builder --chown=appuser:appgroup /workspace/Frontend/.next/static ./.next/static

USER appuser
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:3000/').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "server.js"]
