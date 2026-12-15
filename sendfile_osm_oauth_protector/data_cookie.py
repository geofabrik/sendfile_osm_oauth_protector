import datetime
import urllib.parse
from http.cookies import SimpleCookie

COOKIE_DATE_FORMAT = "%a, %d %b %Y %H:%M:%S GMT"


class DataCookie:
    def __init__(self, config):
        """
        Args:
            config (Config): configuration
        """
        self.config = config

    def _get_expiry_date(self, delta):
        """
        Return the expiry date based on current time.

        Args:
            delta (int): delta in hours

        Returns:
            datetime.datetime
        """
        return datetime.datetime.utcnow() + datetime.timedelta(hours=delta)

    def _output_cookie(self, logged_in, jwt=None):
        """
        Return an instance of http.cookies.SimpleCookie.

        See doc/cookie.md for a description of the contents of the cookie.

        Args:
            logged_in (boolean): if the user is logged in (successfully
                                 authenticated)
            jwt (str): JWT message base64 encoded

        Returns:
            http.cookies.SimpleCookie: the cookie
        """
        cookie = SimpleCookie()
        cookie_name = self.config.cookies["name"]
        if logged_in:
            cookie[cookie_name] = jwt
            cookie[cookie_name]["expires"] = (self._get_expiry_date(self.config.cookies["expiry"])).strftime(COOKIE_DATE_FORMAT)
        else:
            cookie[cookie_name] = "logout"
            # set expiry in the past to get this cookie delete immediately
            cookie[cookie_name]["expires"] = (self._get_expiry_date(-2)).strftime(COOKIE_DATE_FORMAT)
        cookie[cookie_name]["httponly"] = True
        cookie[cookie_name]["path"] = "/"
        if self.config.cookies["secure"]:
            cookie[cookie_name]["secure"] = True
        return cookie

    def _output_query_string(self, logged_in, jwt=None):
        """Return the JSON Web Token as a query string parameter.
        """
        if logged_in:
            return urllib.parse.urlencode({"jwt": jwt})
        else:
            return urllib.parse.urlencode({"jwt": "logout"})

    def _output_cookie_http(self, logged_in, jwt=None):
        return self._output_cookie(logged_in, jwt)[self.config.cookies["name"]].OutputString()

    def _output_cookie_netscape(self, logged_in, jwt=None):
        cookie_name = self.config.cookies["name"]
        c = self._output_cookie(logged_in, jwt)
        values = [self.config.cookies["domain"], "TRUE", c[cookie_name]["path"], str(c[cookie_name]["secure"]).upper()]
        exp = str(int(datetime.datetime.strptime(c[cookie_name]["expires"], COOKIE_DATE_FORMAT).timestamp()))
        val = c[cookie_name].value
        values.extend([exp, cookie_name, val])
        net_str = "# Netscape HTTP Cookie File\n"
        net_str += "." + "\t".join(values)
        return net_str

    def logout_cookie(self):
        """
        Return a cookie for a logged out user.

        Returns:
            http.cookies.SimpleCookie: the cookie
        """
        return self._output_cookie_http(False)

    def read_cookie(self, environ, query_params):
        """
        Read cookies from the enviroment variables.
        If no cookie is provided, fall back on 'jwt' query string parameter.

        Args:
            environ (Dictionary): contains CGI environment variables (see PEP 0333)
            query_params (Dictionary): query string parameters as returned by urllib.parse.parse_qs

        Returns:
            http.cookies.SimpleCookie: successfully read cookie, None otherwise
        """
        self.cookie = None
        cookie_name = self.config.cookies["name"]
        if "HTTP_COOKIE" in environ:
            cookie = SimpleCookie(environ["HTTP_COOKIE"])
            if cookie_name in cookie:
                self.cookie = cookie
        elif "jwt" in query_params:
            jwt = query_params.get("jwt", [None])[0]
            if jwt:
                self.cookie = SimpleCookie()
                self.cookie[cookie_name] = jwt
