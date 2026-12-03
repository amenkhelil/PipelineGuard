# Production-ready Dockerfile for SecureShare Flask Application
FROM python:3.11-slim

# Prevent Python from writing .pyc files and enable unbuffered logging
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FLASK_HOST=0.0.0.0

WORKDIR /app

# Install dependencies in a separate layer for optimal caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source code
COPY . .

# Create non-root user and setup directories with proper permissions
RUN useradd -m -u 1000 appuser && \
    mkdir -p /app/uploads /app/database && \
    chown -R appuser:appuser /app

USER appuser

EXPOSE 5000

# Health check to verify application readiness
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:5000/health')" || exit 1

CMD ["python", "app.py"]
