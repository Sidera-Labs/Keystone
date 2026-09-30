FROM node:22-alpine

WORKDIR /app

# Install from the lockfile, without running dependency lifecycle scripts.
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts

COPY . .

# Signing and cookie keys land here. Create it owned by the runtime user so the
# named volume inherits that ownership on first mount.
RUN mkdir -p /data && chown -R node:node /data /app

ENV NODE_ENV=production
EXPOSE 3000
USER node

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
  CMD node -e "fetch('http://127.0.0.1:3000/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "src/index.js"]
