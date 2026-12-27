FROM python:3.12-slim
WORKDIR /app
COPY main.py app.py ./
ENV WORK_DIR=/tmp/work
CMD ["python3","main.py"]
