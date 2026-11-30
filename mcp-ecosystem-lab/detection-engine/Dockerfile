FROM python:3.11-slim
WORKDIR /app
RUN pip install flask requests redis
COPY app.py .
EXPOSE 5070
CMD ["python", "app.py"]
