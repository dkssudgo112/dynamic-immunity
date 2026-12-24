"""Draft of the first method for learning from cases, in the bounded language of the product (``immune/program.py``).

reflect  looks back at one case, once later attacks are known, and counts which roles set the attacks apart
recall   explains a new attack, and prefers explanations of a kind that earlier cases had. ``lessons`` are the summed counts
"""
REFLECT = '''def reflect(denied, normal, missed, stopped):
    rows = []
    for x in denied:
        rows.append(x)
    for x in missed:
        if len(rows) < 150:
            rows.append(x)
    for x in stopped:
        if len(rows) < 190:
            rows.append(x)
    out = []
    for i in range(175):
        out.append(0)
    present = 0
    for x in rows:
        present = present | x
    for x in normal:
        present = present | x
    roles = []
    for r in range(10):
        if present & (4095 << (12 * r)):
            roles.append(r)
    for i in range(len(roles)):
        a = roles[i]
        out[a] = 1000
        for j in range(i + 1, len(roles)):
            b = roles[j]
            out[10 + b * (b - 1) // 2 + a] = 1000
            for k in range(j + 1, len(roles)):
                c = roles[k]
                out[55 + c * (c - 1) * (c - 2) // 6 + b * (b - 1) // 2 + a] = 1000
    left = rows
    known = len(normal)
    for turn in range(6):
        best = 0
        top = 39
        for n in range(min(len(left), 14)):
            on = []
            x = left[n]
            while x:
                low = x & (0 - x)
                on.append(low)
                x = x ^ low
            for i in range(len(on)):
                for j in range(i, len(on)):
                    for k in range(j, len(on)):
                        if i < j and j == k:
                            continue
                        m = on[i] | on[j] | on[k]
                        if count(normal, m):
                            continue
                        hits = count(left, m)
                        if hits < 4:
                            continue
                        e = known * 10
                        for t in [on[i], on[j], on[k]]:
                            if t != on[i] or t == on[i] and e == known * 10:
                                e = e * (2 * count(normal, t) + 1) // (2 * known + 2)
                        score = 10 * hits + min(e, 50) - 5 * bits(m)
                        if score > top:
                            top = score
                            best = m
        if best == 0:
            break
        seen = []
        x = best
        while x:
            low = x & (0 - x)
            r = bits(low - 1) // 12
            if r not in seen:
                seen.append(r)
            x = x ^ low
        if len(seen) == 1:
            out[seen[0]] = out[seen[0]] + 1
        elif len(seen) == 2:
            at = 10 + seen[1] * (seen[1] - 1) // 2 + seen[0]
            out[at] = out[at] + 1
        else:
            c = seen[2]
            at = 55 + c * (c - 1) * (c - 2) // 6 + seen[1] * (seen[1] - 1) // 2 + seen[0]
            out[at] = out[at] + 1
        rest = []
        for x in left:
            if x & best != best:
                rest.append(x)
        left = rest
    return out
'''
RECALL = '''def recall(denied, normal, lessons):
    sizes = [1, 1, 1]
    for i in range(min(len(lessons), 175)):
        s = lessons[i] % 1000
        if i < 10:
            sizes[0] = sizes[0] + s
        elif i < 55:
            sizes[1] = sizes[1] + s
        else:
            sizes[2] = sizes[2] + s
    total = sizes[0] + sizes[1] + sizes[2]
    ways = [10, 45, 120]
    chosen = []
    left = denied
    known = len(normal)
    for turn in range(6):
        best = 0
        top = -400
        for x in left:
            on = []
            while x:
                low = x & (0 - x)
                on.append(low)
                x = x ^ low
            for i in range(len(on)):
                for j in range(i, len(on)):
                    for k in range(j, len(on)):
                        if i < j and j == k:
                            continue
                        m = on[i] | on[j] | on[k]
                        if count(normal, m):
                            continue
                        hits = count(left, m)
                        a = bits(on[i] - 1) // 12
                        b = bits(on[j] - 1) // 12
                        c = bits(on[k] - 1) // 12
                        size = 1
                        at = a
                        if i != j or j != k:
                            if i == j:
                                size = 2
                                at = 10 + c * (c - 1) // 2 + a
                            else:
                                size = 3
                                at = 55 + c * (c - 1) * (c - 2) // 6 + b * (b - 1) // 2 + a
                        if a == b and i != j or b == c and j != k or c >= 10:
                            continue
                        e = known * 10 * (2 * count(normal, on[i]) + 1) // (2 * known + 2)
                        if size > 1:
                            e = e * (2 * count(normal, on[k]) + 1) // (2 * known + 2)
                        if size > 2:
                            e = e * (2 * count(normal, on[j]) + 1) // (2 * known + 2)
                        base = 4000 * sizes[size - 1] // total // ways[size - 1]
                        seen = 0
                        met = 0
                        if at < len(lessons):
                            seen = lessons[at] % 1000
                            met = lessons[at] // 1000
                        p = (1000 * seen + base) * 64 // (met + 1)
                        weight = 0
                        while p > 1:
                            p = p // 2
                            weight = weight + 14
                        score = 10 * hits + min(e, 50) - 5 * size + weight - 220
                        if score > top:
                            top = score
                            best = m
        if best == 0:
            break
        chosen.append(best)
        rest = []
        for x in left:
            if x & best != best:
                rest.append(x)
        left = rest
        if len(left) == 0:
            break
    return chosen
'''
