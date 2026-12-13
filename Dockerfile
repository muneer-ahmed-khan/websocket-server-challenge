FROM python:3.14-slim
WORKDIR /app
COPY server.py .
USER 10001:10001
EXPOSE 9001
ENTRYPOINT ["python", "-B", "server.py", "--host", "0.0.0.0"]
