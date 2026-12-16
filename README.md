# sendfile-osm-oauth-protector

This tool is designed as an drop-in replacement for web applications which
should only be accessible to OpenStreetMap contributors.

The OpenStreetMap contributor is asked to authorize read access to the user's
OpenStreetMap settings.  Sendfile-osm-oauth-protector will use the granted
access to verify that an OpenStreetMap contributor. If the verification
succeeds, the contributor gets a JSON Web Token as a cookie.

The web application can either consists of static files or it can be served
via a reverse proxy. Sendfile-osm-oauth-protector supports both use cases.
This tool is designed to be used with Apache and mod_wsgi on Linux. If mod_wsgi is not
run in daemon mode, only static file hosting is supported.

This repository also contains a client program written in Python to retrieve
automate the authentication and OAuth authorization process to make it possible
to access the protected ressources without human interaction.

Application administrators using this tool can decide which requirements a user
has to meet:

* The user has an OpenStreetMap account and is logged in (default, cannot be disabled).
* The account is older than *n* hours.
* The account has more than *n* changesets.
* The user is not blocked.

These information will NOT be stored in the JSON Web Token.

The informaton for these requirements are retrieved from the OpenStreetMap API
when the JSON Web Token is created or renewed due to expiry. In the meantime,
any changes to the users' properties (e.g. increased number of changesets) will
not be taken into account unless they log out and log in again.

If multiple criteria are selected, they are combined using an `AND` operator.

## Requirements

### Client

The client requires Python 3 and the Requets library.

Debian/Ubuntu: `apt install python3 python3-requets`

Pip: `pip install requests`


### Server

This tool is suitable for statically served websites only using Apache.

Requirements:

* Apache
* mod_wsgi (recommended) or any other WSGI server

If you do not use mod_wsgi in daemon mode or if you use a WSGI server which does
not delegate file serving to the web server, all files to be delivered to the client
must be located in the document root or you have to rewrite the requested HTTP paths
before the web server hands over the request to the WSGI application.

## Documentation

### For users

This repository contains a [client programme written in Python](oauth_cookie_client.py) to retrieve cookies without user interaction. The [client documentation](doc/client.md) explains its usage.

There is a [cookie status API](doc/cookie_status_api.md) telling you whether your cookie is still valid. Depending on server settings, cookies are valid for a few hours only (default: 48 hours).

If you are interested how things work, have a look at the [desription](doc/cookie.md) what information the cookie contains.


### For admins

If you want to put a static website behind a OSM authentication, read the [setup documentation](doc/setup.md) and [how this tool works](doc/cookie.md).


## License

See [LICENSE.md](LICENSE.md)
