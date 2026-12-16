import datetime
import urllib.parse
import requests
from requests_oauthlib import OAuth2Session
import jwt
import wsgiref.util

from sendfile_osm_oauth_protector.data_cookie import DataCookie
from sendfile_osm_oauth_protector.authentication_state import AuthenticationState
from sendfile_osm_oauth_protector.oauth_error import OAuthError
from sendfile_osm_oauth_protector.token_format import TokenFormat


class OAuthDataCookie(DataCookie):
    user_agent = "sendfile_osm_oauth_protector"
    algorithm = 'HS384'

    def __init__(self, config, environ, cookie_api=False):
        """
        Args:
            config (Config): configuration
            environ (Dictionary): contains CGI environment variables (see PEP 0333)
            cookie_api (boolean): whether called from check_access.py or as part of the Cookie REST API
        """
        super(OAuthDataCookie, self).__init__(config)
        self.query_params = urllib.parse.parse_qs(environ["QUERY_STRING"])
        self.read_cookie(environ, self.query_params)
        self.environ = environ
        self.cookie_api = cookie_api
        self.path_info = environ["PATH_INFO"]
        self.script_name = environ["SCRIPT_NAME"]
        self.access_token = ""
        self.valid_until = datetime.datetime.utcnow() - datetime.timedelta(hours=config.cookies["expiry"])

    def get_oauth_session(self, path=None, state=None):
        redirect_uri = self.config.oauth2["callback"]
        if self.cookie_api:
            host_and_proto = OAuthDataCookie.reconstruct_url(environ=self.environ, with_path=False, with_qs=False, append_to_qs=None)
            redirect_uri = "{}{}?action=get_access_token_cookie".format(host_and_proto, self.config.cookies["cookie_api"])
        if path:
            query_str_appendix = "path={}".format(urllib.parse.quote(path))
            redirect_uri = "{}?{}".format(redirect_uri, query_str_appendix)
        return OAuth2Session(self.config.oauth2["client_id"], redirect_uri=redirect_uri, scope=self.config.oauth2["_scope"], state=state)

    def reconstruct_url(environ, with_path=True, with_qs=False, append_to_qs=None, skip_keys=[]):
        """
        Reconstruct the URL.

        The implementation was taken from PEP 0333

        Args:
            environ (Dictionary): contains CGI environment variables (see PEP 0333)
            with_path (Boolean): add the path
            with_qs (Boolean): add the query string if any
            append_to_qs (str): append this ESCAPED string to the query string. No leading `&` character required.
            skip_keys (str): keys of the old query string which should not be appended to the query string

        Returns:
            str: the URL
        """
        url = environ["wsgi.url_scheme"] + "://"

        if environ.get("HTTP_HOST"):
            url += environ["HTTP_HOST"]
        else:
            url += environ["SERVER_NAME"]

            if environ["wsgi.url_scheme"] == "https":
                if environ["SERVER_PORT"] != "443":
                    url += ":" + environ["SERVER_PORT"]
            else:
                if environ["SERVER_PORT"] != "80":
                    url += ":" + environ["SERVER_PORT"]
        if with_path:
            url += urllib.parse.quote(environ.get("SCRIPT_NAME", ""))
            url += urllib.parse.quote(environ.get("PATH_INFO", ""))
        if with_qs and environ.get('QUERY_STRING'):
            qs = environ['QUERY_STRING'].split("&")
            # remove skip_key and its value from query_string
            for sk in skip_keys:
                for p in qs:
                    if p.startswith("{}=".format(sk)):
                        qs.remove(p)
            if append_to_qs:
                qs.append(append_to_qs)
            url += '?' + "&".join(qs)
        else:
            if append_to_qs:
                url += '?' + append_to_qs
        return url

    def get_authorization_url(self):
        """
        Get the authorization URL

        Args:
            environ (dict): environ dictionary according to WSGI standard

        Returns:
            str: authorization URL
        """
        # add path to query_string of the redirect URI because the list of paths we protect is very long.
        oauth = self.get_oauth_session(self.environ["PATH_INFO"])
        authorization_url, state = oauth.authorization_url(self.config.oauth2["authorization_url"])
        return authorization_url

    def get_access_token_from_api(self):
        """
        Retrieve an access_token from the OSM API using the authorization code.

        The resulting tokens will be saved as properties of this class.

        Raises:
            OAuthError: if any OAuth related exception occured
        """
        try:
            state = self.query_params["state"][0]
            path = None
            if not self.cookie_api:
                path = self.query_params["path"][0]
        except KeyError as err:
            raise OAuthError("state or path is missing.", "400 Bad Request") from err
        token = None
        try:
            oauth = self.get_oauth_session(path, state)
            request_uri = wsgiref.util.request_uri(self.environ)
            token = oauth.fetch_token(self.config.oauth2["token_url"], authorization_response=request_uri, client_secret=self.config.oauth2["client_secret"])
        except Exception as err:
            raise OAuthError("Authentication Failure: Failed to fetch access token from OSM API", "424 Failed Dependency") from err
        try:
            self.access_token = token["access_token"]
        except KeyError as err:
            raise OAuthError("Incomplete response of OSM API, access_token is missing.", "502 Bad Gateway") from err

    def parse_cookie_step3(self, token_claims):
        """Extract data from parsed JWT token claims: expiry

        Args:
            token_claims (dic5) : the claims (returned by jwt.decode())

        Throws:
            OAuthError : if needed data could not be found
        """
        try:
            self.valid_until = datetime.datetime.fromtimestamp(token_claims["exp"])
            if not token_claims.get("is_osm_u", False):
                return False
        except OverflowError as err:
            raise OAuthError("Date overflow error, your C library does not suppoert 64-bit time_t.", "500 Internal Server Error") from err
        except KeyError as err:
            raise OAuthError("Expiry missing in JWT", "400 Bad Request") from err
        return True

    def called_callback_path(self):
        return self.script_name == "/oauth2_callback"

    def get_state(self):
        """
        Check if the signature of the cookie is valid, decrypt the cookie.

        Returns:
            AuthenticationState
        """
        ITERATION2_KEYS = {"code", "state", "path"}
        is_redirected_from_osm = False
        if (ITERATION2_KEYS & set(iter(self.query_params))) == set(ITERATION2_KEYS):
            is_redirected_from_osm = self.called_callback_path()
        # If the landing_page query string parameter was set, the client comes from the
        # landing page where they were informed about the terms of use for this service.
        landing_page = self.query_params.get(self.config.oauth2["landing_page_url_param"], ["false"])
        if self.cookie is None and landing_page[0] == "true":
            return AuthenticationState.NONE
        elif self.cookie is None and is_redirected_from_osm:
            return AuthenticationState.LOGGED_IN
        elif self.cookie is None or self.cookie == 'logout':
            return AuthenticationState.SHOW_LANDING_PAGE
        try:
            jwt_claims = jwt.decode(self.cookie[self.config.cookies["name"]].value, self.config.cookies["key"], algorithms=[OAuthDataCookie.algorithm])
        except jwt.exceptions.PyJWKError:
            # Failed to decode or verify JWT
            if is_redirected_from_osm:
                # Likely old cookie but client trying to authenticate again.
                return AuthenticationState.LOGGED_IN
            if landing_page[0] != "true":
                return AuthenticationState.SHOW_LANDING_PAGE
            # landing page has been seen already
            return AuthenticationState.NONE
        except Exception:
            return AuthenticationState.SIGNATURE_VERIFICATION_FAILED
        if not self.parse_cookie_step3(jwt_claims):
            return AuthenticationState.SHOW_LANDING_PAGE
        # If users sends us an old cookie but it is too old and has parameters like being redirected back to our site,
        # treat him like being redirected from OSM back to our site.
        if is_redirected_from_osm and datetime.datetime.utcnow() > self.valid_until:
            return AuthenticationState.LOGGED_IN
        if datetime.datetime.utcnow() > self.valid_until:
            return AuthenticationState.EXPIRED
        return AuthenticationState.OAUTH_ACCESS_TOKEN_VALID

    def check_with_osm_api(self):
        """
        Initiate checking of the authorization and reset the validity of the
        cookie if the check passed.

        Returns:
            boolean: result of _check_with_osm_api()

        Raises:
            OAuthError: as raised by _check_with_osm_api()
        """
        if not self._check_with_osm_api():
            return False
        self.valid_until = datetime.datetime.utcnow() + datetime.timedelta(hours=self.config.cookies["expiry"])
        return True

    def _check_with_osm_api(self):
        """
        Recheck the authorization by requesting a protected resource from the OSM API.

        Returns:
            boolean: True if the source could be request, False if the request
                     failed (repsonse code other than 200)

        Raises:
            OAuthError: failed to get a connection to the OSM API or the API responded with code 500
        """
        r = self._api_request("permissions.json")
        if r.status_code != 200:
            return False
        api_response = r.json()
        if type(api_response) is not dict:
            raise OAuthError("Failed to parse response of OSM API when checking the authorization", "502 Bad Gateway")
        permissions = api_response.get("permissions", [])
        # Check if all permissions required
        if not all("allow_{}".format(x) in permissions for x in self.config.oauth2["_scope"]):
            raise OAuthError("You did not grant sufficient permissions in order to check if you are entitled to access the protected resource.", "403 Forbidden")
        return self._test_user_requirements()

    def _test_user_requirements(self):
        """Check if the user meets the requirements w.r.t. changeset count, account age and ban status.

        Returns:
            boolean: test result
        """
        # Check if we have to make a second API call at all.
        requi = self.config.user_requirements
        if requi["min_changesets"] <= 0 and requi["min_age_hours"] <= 0 and not requi["unblocked_only"]:
            return True
        r = self._api_request("user/details.json")
        if r.status_code != 200:
            return False
        try:
            data = r.json().get("user", {})
        except:
            raise OAuthError("Failed to parse response of OSM API when checking further authorization requirements", "502 Bad Gateway")
        if type(data) is not dict:
            raise OAuthError("Failed to parse response of OSM API when checking further authorization requirements", "502 Bad Gateway")
        result = True
        try:
            if requi["min_changesets"] > 0:
                cs_count = data.get("changesets", {}).get("count", 0)
                result = result and cs_count >= requi["min_changesets"]
            account_hours = 0
            account_created_str = data.get("account_created")
            if account_created_str:
                account_created = datetime.datetime.fromisoformat(account_created_str)
                account_hours = (datetime.datetime.now(datetime.timezone.utc) - account_created).total_seconds() / 3600
            result = result and account_hours >= requi["min_age_hours"]
        except (ValueError, KeyError):
            raise OAuthError("Failed to parse response of OSM API when processing account age information", "502 Bad Gateway")
        active_blocks = data.get("blocks", {}).get("received", {}).get("active", 0) > 0
        result = result and (not requi["unblocked_only"] or active_blocks == 0)
        return result

    def _api_request(self, path):
        """Make a HTTP GET request to the OSM API.

        Returns:
            requests.Response: result of the request with status code, body etc.

        Raises:
            ConnectionError: if network connection fails
        """
        url = "{}{}".format(self.config.oauth2["api_url_base"], path)
        headers = {
            "Authorization": "Bearer {}".format(self.access_token),
            "User-Agent": "{} @ {}".format(OAuthDataCookie.user_agent, self.config.cookies["domain"]),
        }
        try:
            r = requests.get(url=url, headers=headers)
        except ConnectionError as err:
            raise OAuthError("failed to (re)check the authorization", "502 Bad Gateway") from err
        if r.status_code == 500:
            raise OAuthError("received error 500 when (re)checking the authorization", "502 Bad Gateway")
        if r.status_code != 200:
            return False
        return r

    def output(self, output_format=TokenFormat.HTTP):
        """
        Return an instance of http.cookies.SimpleCookie.

        See doc/cookie.md for a description of the contents of the cookie.

        This method concatenates the access token and date
        when the next full check has to be done. This concatenated string is
        encrypted, signed and handed over to _output_cookie() whose result will
        be returned.
        """
        payload = {"exp": self.valid_until.timestamp(),
                   "is_osm_u": True}
        jwt_encoded = jwt.encode(payload, self.config.cookies["key"], OAuthDataCookie.algorithm)
        if output_format == TokenFormat.HTTP:
            return self._output_cookie_http(True, jwt_encoded)
        elif output_format == TokenFormat.NETSCAPE:
            return self._output_cookie_http(True, jwt_encoded)
        return self._output_query_string(True, jwt_encoded)
