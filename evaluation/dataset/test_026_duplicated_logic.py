def price_with_tax(item):
    if item["type"] == "book":
        return item["price"] + item["price"] * 0.05
    else:
        return item["price"] + item["price"] * 0.05
