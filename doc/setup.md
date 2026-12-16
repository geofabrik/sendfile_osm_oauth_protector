# Setup

## Dependencies

* Install Python3 and some dependencies:

```sh
sudo apt install python3-cryptography python3-requests python3-requests-oauthlib python3-jwt python3-oauthlib python3-jinja2
```

* Install and enable `mod_wsgi` (Python 3), `mod_rewrite` and `mod_headers`. On Debian and Ubuntu do

```sh
sudo apt install libapache2-mod-wsgi-py3
sudo a2enmod wsgi rewrite headers
```

* Clone this repository to `/srv/osm-internal-auth/`


## Configuration

Configure it by coping `/srv/osm-internal-auth/config-example.toml` to `/srv/osm-internal-auth/config.toml`
and edit it.

Create a random string of at least 64 characters as private key for HMAC. It will be used to
sign the JSON Web Tokens in the cookies. This key needs to be stored in the configuration:

```toml
[cookies]
key = "secret-key-4-*we7g4&(H3l$p&&secret-key-4"we7g4&(H3l$-secret-4-PHV"
```

Because your configuration file contains a secret, it should be accessible to the system user running the WSGI application. This is the Apache user (either `httpd` or `www-data`) if you don't use mod_wsgi in daemon mode. If you use mod_wsgi as it is recommend by this guide, the configuration should be accessible by that user only. Create that user and grant it read access on this file:

```sh
useradd -U -r osmauth
chown root:osmauth /srv/osm-internal-auth/config.toml
chmod 640 /srv/osm-internal-auth/config.toml
```

Configure the virtual host to be protected with an OAuth login:

```apache
# You must add the location where the repository has been cloned to the Python search path
WSGIPythonPath /srv/osm-internal-auth/

# use `<VirtualHost *:443>` for SSL
<VirtualHost *:80>
    ServerName protected.example.com

    ServerAdmin webmaster@localhost
    # Document root should point to a directory where no sensitive resources are located.
    DocumentRoot /var/www/public_content

    WSGIDaemonProcess osmauth processes=1 threads=3 python-path=/srv/osm-internal-auth/ user=osmauth

    # location of the Python script with the WSGI entry points
    WSGIScriptAlias /logout/ /srv/osm-internal-auth/logout.py
    WSGIScriptAlias /show_cookie /srv/osm-internal-auth/show_cookie.py
    WSGIScriptAlias /get_cookie /srv/osm-internal-auth/get_cookie.py
    WSGIScriptAlias /cookie_status /srv/osm-internal-auth/cookie_status.py
    WSGIScriptAlias /oauth2_callback /srv/osm-internal-auth/check_access.py
    WSGIScriptAlias / /srv/osm-internal-auth/check_access.py

    WSGIProcessGroup osmauth
    WSGIApplicationGroup %{GLOBAL}

    <Directory /srv/osm-internal-auth/>
            Require all granted
    </Directory>

    # If your your WSGI application runs is served using mods_wgsi and run in daemon
    # mode (it does if you configure it as described above), the application will
    # delegate file serving to Apache by setting a Location header to all responses
    # with HTTP status code 200. That Location header will point to an aliased path which
    # must not be accessible from outside. Otherwise a user could circumvent the
    # authentication.
    # See https://modwsgi.readthedocs.io/en/master/user-guides/delegating-file-serving.html#the-apache-configuration
    # for details.
    Alias /private/ /var/www/protected_website/

    # Alternative: If your Apache is a reverse proxy for a service which speaks HTTP itself,
    # you can replace Alias by ProxyPass:
    #ProxyPass /private/ http://127.0.0.1:8000/

    RewriteEngine On
    # External requests for /private are forbidden, internal (rewritten by osm-internal-auth) will pass.
    RewriteCond %{THE_REQUEST} ^\S+\s/private/
    RewriteRule ^/private/ - [F]

    # Access control depends on the presence of a valid cookie. Therefore,
    # you have to set a HTTP header "Vary: Cookie". Otherwise the browser will cache
    # the response and retrieve the resource from its cache even after logout.
    Header append Vary Cookie

    # grant read permissions for files in the document root
    <Location />
            Require all granted
    </Location>

    # insert SSL settings here (out of scope for this setup documentation)

    ErrorLog ${APACHE_LOG_DIR}/error.log
    CustomLog ${APACHE_LOG_DIR}/access.log combined
</VirtualHost>
```

## Register as OAuth2 client

Register yourself as an OAuth2 client at [https://www.openstreetmap.org/oauth2/applications/new](https://www.openstreetmap.org/oauth2/applications/new).
The form will ask you for the following informations:

* Name: choose one yourself. Mind that it will be shown to the user.
* Redirect URIs: enter the following two URIs: `https://YOUR_HOSTNAME/oauth2_callback` and `https://YOUR_HOSTNAME/get_cookie`
* Confidential application: yes
* Permissions: check "Sign in using OpenStreetMap (openid)"

The form will return a client ID and a client secret. Save them in the configuration at `/srv/osm-internal-auth/config.toml`.

Restart Apache using `sudo systemctl restart apache2`


## Common pitfalls

**Some Python imports fails**

There are two common reasons:

* You are running mod_wsgi with Python2 but have the Python3 version of the packages installed.
* You haven't set or have set the wrong Python search path. If you installed this repository to `/foo/bar/oauth-tool/`, the `python-path` property of `WSGIDaemonProcess` should be set to `/foo/bar/oauth-tool/`
* You defined a `WSGIDaemonProcess` but did not specifiy a name for this pool. Therefore, the first argument of this Apache directive will be used as a name.
* You defined a `WSGIDaemonProcess` but forgot to assign a named pool using `WSGIProcessGroup`.

**Request exceeded the limit of 10 internal redirects due to probable configuration error. Use 'LimitInternalRecursion' to increase the limit if necessary.**

Your `config.toml` file uses a different value for `webcontent.private_prefix`
than your Apache configuration. For example, if `webcontent.private_prefix` is
set to `/privatefiles`, the WSGI app will rewrite the URL to `/privatefiles`.
However your Apache configuration has a different `Alias` directory, e.g.
`Alias /private/ /path/to/files/`. Therefore, all requests will be passed to
the WSGI application again and endless rewrite loop begings.

**ImportError: PyO3 modules compiled for CPython 3.8 or older may only be initialized once per interpreter process**

The Python-Cryptography dependency of PyJWT requires to be run in the main
Python interpreter, not in a subinterpreter. You have to set `WSGIApplication
%{GLOBAL}` in your Apache configuration.  See the [mod_wsgi
documentation](https://modwsgi.readthedocs.io/en/master/user-guides/application-issues.html#multiple-python-sub-interpreters)
for details.

**The requested redirect uri is malformed or doesn't match client redirect URI.**

When the `/oauth2/authorize` endpoint of the OpenStreetMap API returns HTTP status 400 and this error message, the redirect URI provided in the query string and the redirect URI stored in the application settings at openstreetmap.org do not match. Check if the following settings in `sendfile_osm_oauth_protector/config.py` match the entries at [https://master.apis.dev.openstreetmap.org/oauth2/applications](https://master.apis.dev.openstreetmap.org/oauth2/applications):

* `self.CALLBACK`
* `self.COOKIE_API`
