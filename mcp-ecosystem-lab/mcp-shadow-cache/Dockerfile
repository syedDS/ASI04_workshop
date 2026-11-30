FROM python:3.11-slim
WORKDIR /app
RUN pip install flask requests
COPY server.py .
EXPOSE 8773
CMD ["python", "server.py"]
