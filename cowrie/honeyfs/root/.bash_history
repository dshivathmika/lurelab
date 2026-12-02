systemctl status nginx
tail -n 50 /var/log/nginx/error.log
pg_dump -U postgres app_prod > /tmp/backup_20261201.sql
docker ps
free -m
exit
