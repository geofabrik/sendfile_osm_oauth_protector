# Setup

## Dependencies

* Install Python3 and some dependencies:

```sh
sudo apt install python3-cryptography python3-requests python3-requests-oauthlib python3-nacl python3-oauthlib python3-jinja2
```

* Install and enable `mod_wsgi` (Python 3), `mod_rewrite` and `mod_headers`. On Debian and Ubuntu do

```sh
sudo apt install libapache2-mod-wsgi-py3 libapache2-mod-xsendfile
sudo a2enmod wsgi rewrite headers
```

* Clone this repository to `/srv/osm-internal-auth/`
* Copy the sample configuration from `/srv/osm-internal-auth/sendfile_osm_oauth_protector/config.py.sample` to `/srv/osm-internal-auth/sendfile_osm_oauth_protector/config.py`


## Configuration

* Create a key store and the keys by executing the following command. Select any key name you like. You will have to enter the name of the key and the location of the key store in the configuration (see next step).

```sh
/srv/osm-internal-auth/generate_nacl_keys.py firstCookieKey /var/lib/osm-internal-auth/keys/
```

* Configure it by coping `/srv/osm-internal-auth/sendfile_osm_oauth_protector/config.py.sample` to `/srv/osm-internal-auth/sendfile_osm_oauth_protector/config.py`
and editing it.

* Configure the virtual host to be protected with an OAuth login. 

```apache
# You must add the location where the repository has been cloned to the Python search path
WSGIPythonPath /srv/osm-internal-auth/

# use `<VirtualHost *:443` for SSL
<VirtualHost *:80>
    ServerName protected.example.com

    ServerAdmin webmaster@localhost
    DocumentRoot /var/www/protected_website/

    # PyNaCl < 1.1.0 does not support multithreading and will throw
    # CryptoError("Could not initialize sodium") if the C function
    # sodium_init() is returns 1 because it has been called already.
    # That's why we configure two separate daemon processes, one for
    # all WSGI scripts which don't require PyNaCl, one for the other ones.
    WSGIDaemonProcess no_nacl python-path=/srv/osm-internal-auth/
    # You can increase processes but threads must be 1.
    WSGIDaemonProcess with_nacl processes=3 threads=1 python-path=/srv/osm-internal-auth/

    # You can replace the two WSGIDaemonProcess directives by one directive if
    # you have PyNaCl >= 1.1.0 and use multithreading instead of
    # multiprocessing:
    WSGIDaemonProcess processes=1 threads=3

    # location of the Python script with the WSGI entry points
    WSGIScriptAlias /logout/ /srv/osm-internal-auth/logout.py
    WSGIScriptAlias /show_cookie /srv/osm-internal-auth/show_cookie.py
    WSGIScriptAlias /get_cookie /srv/osm-internal-auth/get_cookie.py
    WSGIScriptAlias /cookie_status /srv/osm-internal-auth/cookie_status.py
    WSGIScriptAlias /oauth2_callback /srv/osm-internal-auth/check_access.py
    WSGIScriptAlias / /srv/osm-internal-auth/check_access.py

    # The following WSGIProcessGroup directives are only necessary with PyNaCl < 1.1.0:
    <Location /show_cookie>
        WSGIProcessGroup no_nacl
    </Location>
    <Location /get_cookie>
        WSGIProcessGroup with_nacl
    </Location>
    <Location /logout>
        WSGIProcessGroup no_nacl
    </Location>
    <Location /cookie_status>
        WSGIProcessGroup with_nacl
    </Location>
    <Location /oauth2_callback>
        WSGIProcessGroup with_nacl
    </Location>
    <Location />
        WSGIProcessGroup with_nacl
    </Location>
    WSGIApplicationGroup %{GLOBAL}

    # All following directives are always required (your PyNaCl version does not matter):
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
    RewriteEngine On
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

The form will return a client ID and a client secret. Save them in the configuration at `/srv/osm-internal-auth/sendfile_osm_oauth_protector/config.py`.

Restart Apache using `sudo systemctl restart apache2`


## Common pitfalls

**Some Python imports fails**

There are two common reasons:

* You are running mod_wsgi with Python2 but have the Python3 version of the packages installed.
* You haven't set or have set the wrong Python search path. If you installed this repository to `/foo/bar/oauth-tool/`, the `python-path` property of `WSGIDaemonProcess` should be set to `/foo/bar/oauth-tool/`

**The requested redirect uri is malformed or doesn't match client redirect URI.**

When the `/oauth2/authorize` endpoint of the OpenStreetMap API returns HTTP status 400 and this error message, the redirect URI provided in the query string and the redirect URI stored in the application settings at openstreetmap.org do not match. Check if the following settings in `sendfile_osm_oauth_protector/config.py` match the entries at [https://master.apis.dev.openstreetmap.org/oauth2/applications](https://master.apis.dev.openstreetmap.org/oauth2/applications):

* `self.CALLBACK`
* `self.COOKIE_API`
