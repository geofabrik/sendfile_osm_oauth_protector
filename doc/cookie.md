# Usage of cookies

This application uses cookies to store the information that a user is entitled to request the protected resource
without a persistent storage or session management on server side.

## Structure of the cookie

The cookies are JSON Web Tokens (RFC 7519).

In the claim set, following information is stored:

* `exp` (number): expiry timestamp of the cookie in seconds since epoch
* `is_osm_u` (boolean): if the user was authenticated

The JSON Web Tokens are signed using a public-private key pair.  The tokens are
not encrypted because it contains no secrets.  The OAuth2 access token is not
stored in the token (it is stored nowhere) because all clients are forced to
reauthenticate after expiry of their token (defaults to 48 hours) in order to
make sharing or stealing token less attractive.

The previous self-made implementation used the same core principles like JSON
Web Tokens but it stored them in a different plain text format.

## Logout

Users can delete the cookie by calling `/logout` which sets a cookie which has the content `logout`. Any later requests to any resource other than `/logout` will be redirected to the authorization form of openstreetmap.org.
