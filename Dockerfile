FROM node:22-alpine

WORKDIR /app
COPY package.json LICENSE README.md openapi.json ./
COPY src/ ./src/
COPY test/ ./test/

CMD ["npm", "test"]
