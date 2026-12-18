# One image for PasskeyBank, PAWS and the evaluation scripts.
# Browser mode needs Chromium: build with  --build-arg WITH_BROWSER=1
FROM python:3.12-slim
ARG WITH_BROWSER=0
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
 && if [ "$WITH_BROWSER" = "1" ]; then python -m playwright install --with-deps chromium; fi
COPY . .
ENV PYTHONUNBUFFERED=1
EXPOSE 8080
CMD ["python", "-m", "passkeybank", "--host", "0.0.0.0", "--port", "8080"]
