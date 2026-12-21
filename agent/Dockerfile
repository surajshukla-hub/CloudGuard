# Used for SIMULATED agents only. A real agent must run directly on the monitored
# host (a container would report the container's metrics, not the host's).
FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /opt/cloudguard-agent
COPY pyproject.toml ./
COPY cloudguard_agent ./cloudguard_agent
RUN pip install . && useradd --system --uid 10002 --home /nonexistent cgagent
USER cgagent
ENTRYPOINT ["cloudguard-agent"]
CMD ["simulate", "--scenario", "normal"]
