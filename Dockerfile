FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .

RUN python -m pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/

# L'application ne tourne pas en root. Elle doit pouvoir écrire sa base SQLite dans app/.
RUN useradd --system --no-create-home securemail && chown securemail /app/app
USER securemail

EXPOSE 5000

CMD ["python", "app/app.py"]