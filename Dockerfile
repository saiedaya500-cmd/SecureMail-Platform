FROM python:3.11-slim

# Installe les correctifs de sécurité Debian publiés depuis la création de l'image de base.
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .

# Les outils d'installation sont retirés ensuite : l'application n'en a pas besoin.
RUN python -m pip install --no-cache-dir -r requirements.txt     && python -m pip uninstall -y setuptools wheel pip

COPY app/ ./app/

# L'application ne tourne pas en root. Elle doit pouvoir écrire sa base SQLite dans app/.
RUN useradd --system --no-create-home securemail && chown securemail /app/app
USER securemail

EXPOSE 5000

CMD ["python", "app/app.py"]