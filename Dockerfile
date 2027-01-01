FROM node:24-alpine
WORKDIR /app
COPY server.js ./
COPY public ./public
RUN mkdir /data && chown node:node /data
USER node
ENV NODE_ENV=production HOST=0.0.0.0 DB_PATH=/data/monarch.db TRUST_PROXY=1
CMD ["node","server.js"]
