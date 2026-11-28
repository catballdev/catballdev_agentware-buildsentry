FROM node:22-alpine

# Create app directory
WORKDIR /app

# Copy package files
COPY package.json ./

# Install dependencies (none in this case)
RUN npm ci --only=production

# Copy source files
COPY src/ ./src/
COPY fixtures/ ./fixtures/
COPY tests/ ./tests/

# Create necessary directories
RUN mkdir -p logs out /tmp/opencode

# Set environment
ENV NODE_ENV=production
ENV BUILDSENTRY_AUDIT=/logs/audit.jsonl

# Default command runs demo
CMD ["node", "src/index.js", "demo"]