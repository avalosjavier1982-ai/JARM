FROM python:3.11-slim
WORKDIR /app
COPY requirements_central.txt .
RUN pip install --no-cache-dir -r requirements_central.txt
COPY . .
ENV PORT=8080
CMD exec gunicorn --bind :$PORT --workers 1 --threads 8 --timeout 120 jurisdi_server_central:app
