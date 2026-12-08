FROM node@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb

WORKDIR /app

COPY package.json package-lock.json ./

RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund

COPY src ./src
COPY runtime ./runtime
COPY migrations/manifest.json ./migrations/manifest.json

USER node

EXPOSE 10000

CMD ["node","src/cloud-main.mjs"]