def average(values):
    return sum(values) / len(values)


def ratio(part, total):
    if total == 0:
        return 0.0
    return part / total
