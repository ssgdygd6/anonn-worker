FROM python:3.12-slim
RUN apt-get update && apt-get install -y p7zip-full && rm -rf /var/lib/apt/lists/* && pip install --no-cache-dir telethon cryptg
WORKDIR /app
COPY main.py app.py standalone.py ./
ENV WORK_DIR=/tmp/work
CMD ["python3","main.py"]
