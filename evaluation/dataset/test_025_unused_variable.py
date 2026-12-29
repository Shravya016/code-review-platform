def compute_total(prices, tax_rate):
    subtotal = sum(prices)
    discount = subtotal * 0.1
    return subtotal * (1 + tax_rate)
