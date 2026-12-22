FROM python:3.12-alpine
RUN adduser -D -H -u 1000 shop && mkdir /data && chown shop /data
COPY app.py /srv/app.py
USER shop
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 8000
CMD ["python", "/srv/app.py"]
