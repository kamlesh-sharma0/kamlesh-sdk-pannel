FROM php:8.3-apache

RUN apt-get update \
 && apt-get install -y --no-install-recommends libpq-dev libicu-dev libonig-dev libzip-dev unzip \
 && docker-php-ext-install pdo_pgsql pgsql intl mbstring zip \
 && a2enmod rewrite headers \
 && sed -ri 's/AllowOverride None/AllowOverride All/g' /etc/apache2/apache2.conf \
 && echo 'ServerName localhost' >> /etc/apache2/apache2.conf \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /var/www/html
COPY . /var/www/html
COPY docker/gen-config.php /usr/local/bin/gen-config.php
RUN php /usr/local/bin/gen-config.php \
 && mkdir -p /var/www/html/private/uploads \
 && chmod -R 775 /var/www/html/private

EXPOSE 10000
