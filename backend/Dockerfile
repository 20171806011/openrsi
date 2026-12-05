FROM python:3.12-slim

ENV OPENBLAS_NUM_THREADS=1 \
    OMP_NUM_THREADS=1 \
    MKL_NUM_THREADS=1 \
    VECLIB_MAXIMUM_THREADS=1 \
    NUMEXPR_NUM_THREADS=1 \
    PYTHONHASHSEED=0 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUTF8=1 \
    PYTHONIOENCODING=utf-8 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY verifier/ /app/verifier/
COPY backend/ /app/backend/
COPY schemas/ /app/schemas/
COPY join.txt /app/join.txt

RUN pip install --no-cache-dir /app/verifier /app/backend

RUN useradd -r -u 10001 -m openrsi \
    && mkdir -p /app/data \
    && chown -R openrsi:openrsi /app/data

USER openrsi

EXPOSE 8000

CMD ["uvicorn", "openrsi_backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
