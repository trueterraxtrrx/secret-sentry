import os

def get_config():
    return {
        "api_key": os.environ["API_KEY"],
        "debug": False,
    }
