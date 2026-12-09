FROM python:3.11-slim

# Installe les correctifs de sécurité Debian publiés depuis la création de l'image de base.
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .

# Les outils d'installation sont retirés ensuite : l'application n'en a pas besoin.
RUN python -m pip install --no-cache-dir -r requirements.txt \
    && python -m pip uninstall -y setuptools wheel pip

COPY app/ ./app/
# Le Security Gate est réutilisé pour afficher sa décision dans la page Monitoring.
COPY security/security_gate.py ./app/security_gate.py

# L'application ne tourne pas en root. La base SQLite est dans /data, un volume persistant.
RUN useradd --system --no-create-home securemail \
    && mkdir /data && chown securemail /data
ENV DATABASE_PATH=/data/securemail.db
USER securemail

EXPOSE 5000

CMD ["python", "app/app.py"]
