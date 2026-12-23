# Runs the whole suite (both targets are started inside the container) and writes out/ to a mounted volume.
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN apt-get update && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 1001 tester
WORKDIR /suite
COPY pyproject.toml ./
COPY secapi ./secapi
COPY vulnapi ./vulnapi
COPY tools ./tools
COPY tests ./tests
RUN pip install -e . \
 && git clone --depth 1 --branch "${SUT_REF:-main}" https://github.com/GeekingDEVIL/fintech-payments-sandbox /opt/sut \
 && pip install /opt/sut \
 && mkdir -p out && chown -R tester:tester /suite
USER tester
CMD ["pytest", "-p", "no:randomly"]
