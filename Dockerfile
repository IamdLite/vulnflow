# VulnFlow tool image: the pipeline with its analysers. PoCs do NOT run here;
# they run in separate network-less sandbox containers (mount the Docker socket).
FROM python:3.12-slim
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends git docker.io \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/vulnflow
COPY pyproject.toml README.md LICENSE ./
COPY vulnflow ./vulnflow
COPY rules ./rules
COPY poc_templates ./poc_templates
RUN pip install --no-cache-dir ".[analysers]"
WORKDIR /work
ENTRYPOINT ["vulnflow"]
CMD ["--help"]
