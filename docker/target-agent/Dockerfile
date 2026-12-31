FROM python:3.13-slim

WORKDIR /app
COPY app.py /app/app.py

RUN useradd --create-home --uid 10001 agent
USER agent

EXPOSE 9001
CMD ["python3", "/app/app.py"]
