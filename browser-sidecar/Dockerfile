FROM mcr.microsoft.com/playwright:v1.48.0-jammy

WORKDIR /app

COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund

COPY server.js ./

# Run as non-root user provided by the Playwright base image
USER pwuser

ENV NODE_ENV=production
ENV PORT=3001
ENV HOST=0.0.0.0
ENV ARIX_BROWSER_CONCURRENCY=6
ENV ARIX_BROWSER_RESTART_EVERY=250

EXPOSE 3001

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 3001) + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "server.js"]
