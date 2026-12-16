import os
import pathlib
import tomllib


class Config:
    def path_relative_to_script(path):
        """Return an absolute path based on a path relative to the executing
        Python script file.
        """
        return pathlib.Path(os.path.realpath(__file__)).parent / path

    def load(path=None):
        config_path = None
        if path is not None:
            config_path = pathlib.Path(path)
        else:
            config_path = Config.path_relative_to_script(pathlib.Path(os.path.join("..", "config.toml")))
        if not config_path.exists():
            raise Exception("Cannot find configuration at {}\n".format(config_path))
        with open(config_path, "rb") as configfile:
            data = tomllib.load(configfile)
        return Config(data)

    def __init__(self, d):
        # Detect mod_wsgi
        self.mod_wsgi_daemon = False
        try:
            import mod_wsgi
            try:
                v = mod_wsgi.version
                self.mod_wsgi_daemon = (mod_wsgi.process_group != "")
            except AttributeError:
                pass
        except (ImportError, ModuleNotFoundError):
            pass
        self.webcontent = {
            "document_root": None,
            "index_listing": False,
        }
        if self.mod_wsgi_daemon:
            self.webcontent["private_prefix"] = None
        else:
            self.webcontent["index_pages"] = None
        self.mime_types = {
        }
        self.oauth2 = {
            "authorization_url": None,
            "token_url": None,
            "api_url_base": None,
            "callback": None,
            "client_id": None,
            "client_secret": None,
            "_scope": ["openid"],
        }
        self.user_requirements = {
            "min_changesets": 0,
            "min_age_hours": 0,
            "unblocked_only": False,
        }
        self.cookies = {
            "key": None,
            "name": None,
            "secure": True,
            "domain": None,
            "expiry": 48,
            "cookie_api": None,
        }
        self.templates = {
            "templates_path": None,
            "landing_page": "landing_page.tmpl",
            "index_listing": "index.tmpl",
        }
        self.landing_page_template = {}
        keys = ["webcontent", "mime_types", "oauth2", "cookies", "templates", "user_requirements", "landing_page_template"]
        for group_name in keys:
            obj = getattr(self, group_name)
            dd = d[group_name]
            for k, v in dd.items():
                if k.startswith("_"):
                    # Keys starting with a underscore cannot be set by user.
                    continue
                obj[k] = v
            # Check that all mandatory values are set
            for k, v in obj.items():
                if v is None:
                    raise Exception("Mandatory config setting {}.{} is unset.\n".format(group_name, k))
        if len(self.mime_types) == 0 and not self.mod_wsgi_daemon:
            raise Exception("Mime type configuration is missing. Please populate mime_type section of config.ini.\n")
        # If templates path is not absolute, we have to make it.
        templates_path = pathlib.Path(self.templates["templates_path"])
        if not templates_path.is_absolute():
            self.templates["templates_path"] = Config.path_relative_to_script(pathlib.Path(os.path.join("..", templates_path)))
        # Add scopes required to resolve user_requirements
        requi = self.user_requirements
        if requi["min_changesets"] > 0 or requi["min_age_hours"] > 0 or requi["unblocked_only"]:
            self.oauth2["_scope"].append("read_prefs")
