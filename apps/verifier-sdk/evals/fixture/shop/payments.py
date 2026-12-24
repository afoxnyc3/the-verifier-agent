import paylib

from . import config


def charge(order_id, amount_cents):
    client = paylib.Client(config.GATEWAY_URL, api_key=config.API_KEY)
    return client.charge(order_id=order_id, amount=amount_cents)
