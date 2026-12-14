FROM node:22-bookworm-slim AS build
WORKDIR /work
COPY package.json package-lock.json tsconfig.json tsup.config.ts ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY src/ src/
RUN npm run build

FROM node:22-bookworm-slim
WORKDIR /app
COPY --from=build /work/dist/ ./dist/
COPY package.json LICENSE ./
USER node
ENTRYPOINT ["node","/app/dist/cli.js"]
CMD ["--help"]
