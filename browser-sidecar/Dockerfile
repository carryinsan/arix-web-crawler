FROM mcr.microsoft.com/playwright:v1.48.0-jammy

WORKDIR /app

# Install iptables (kernel SSRF egress firewall) and gosu (privilege drop to pwuser)
RUN apt-get update \
    && apt-get install -y --no-install-recommends iptables gosu \
    && rm -rf /var/lib/apt/lists/*

COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund

COPY server.js ./
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh && chown -R pwuser:pwuser /app

ENV NODE_ENV=production
ENV PORT=3001
ENV HOST=0.0.0.0
ENV ARIX_BROWSER_CONCURRENCY=6
ENV ARIX_BROWSER_RESTART_EVERY=250
ENV ARIX_EGRESS_FIREWALL_STRICT=1

EXPOSE 3001

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 3001) + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

# Entrypoint applies kernel iptables/ip6tables RFC1918/IMDS/ULA DROP rules, then execs gosu pwuser
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["node", "server.js"]
