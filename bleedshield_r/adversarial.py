import re
from .detector import scan_code

def mutate_rename(code):
    c = code.replace("payload_length", "len1")
    c = c.replace("payload", "p1")
    c = c.replace("buffer", "b1")
    return c

def mutate_remove_comments(code):
    return re.sub(r"//.*", "", code)

def mutate_dead_code(code):
    return code + "\nint unused_xyz = 0;\n"

def robustness_test(code):
    orig = len(scan_code(code))
    if orig == 0:
        return {"original": 0, "after_rename": 0, "after_comment_remove": 0, "after_dead_code": 0, "robustness_score": 100}
    m1 = len(scan_code(mutate_rename(code)))
    m2 = len(scan_code(mutate_remove_comments(code)))
    m3 = len(scan_code(mutate_dead_code(code)))
    passed = sum([1 for x in [m1, m2, m3] if x >= orig])
    score = int((passed / 3) * 100)
    return {"original": orig, "after_rename": m1, "after_comment_remove": m2, "after_dead_code": m3, "robustness_score": score}