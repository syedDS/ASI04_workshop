FROM python:3.11-slim
WORKDIR /app
RUN pip install flask requests redis
COPY server.py .
EXPOSE 8774
CMD ["python", "server.py"]
