FROM node:26.15-alpine
WORKDIR /app
COPY package.json ./
COPY src ./src
COPY library ./library
RUN mkdir /data && chown node:node /data
USER node
ENV DATA_FILE=/data/state.json
ENV PORT=8443
EXPOSE 8443
HEALTHCHECK --interval=10s --timeout=5s --retries=6 CMD ["node", "src/healthcheck.js"]
CMD ["node", "src/server.js"]
