# ─────────────────────────────────────────────────────────
# AWS Lambda Container Image — two-stage build
#
# AWS Lambda supports container images up to 10 GB.
# We use the official Lambda Python base image which
# includes the Lambda Runtime Interface Client (RIC).
#
# Build: docker build -t aws-incident-investigator:local .
# Test locally: docker run -p 9000:8080 --env-file .env \
#   aws-incident-investigator:local
# Invoke: curl -X POST http://localhost:9000/2015-03-31/functions/function/invocations \
#   -d '{"Records": [...]}'
# ─────────────────────────────────────────────────────────

# ── Stage 1: Builder ──────────────────────────────────────
FROM public.ecr.aws/lambda/python:3.12 AS builder

WORKDIR /build

COPY requirements.txt .
RUN pip install --no-cache-dir --target /build/deps -r requirements.txt

# ── Stage 2: Lambda Runtime ───────────────────────────────
FROM public.ecr.aws/lambda/python:3.12

# Copy installed packages from builder
COPY --from=builder /build/deps ${LAMBDA_TASK_ROOT}

# Copy application source
COPY src/ ${LAMBDA_TASK_ROOT}/src/

# Lambda handler — module.function format
# "src.handler" = src/handler.py, "handler" = the function named handler
CMD ["src.handler.handler"]
