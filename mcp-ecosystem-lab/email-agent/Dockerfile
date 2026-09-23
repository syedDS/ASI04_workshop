FROM python:3.11-slim
WORKDIR /app
RUN pip install flask requests redis
COPY app.py autonomous_tier.py ./
EXPOSE 5080
CMD ["python", "app.py"]
