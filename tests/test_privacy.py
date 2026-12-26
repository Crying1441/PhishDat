import pytest
from check_privacy import find_problems, scan

# Built from pieces, so this file doesn't set off the scan itself.
BAD = ["ghp" + "_" + "a1" * 12, "sk" + "-" + "a1" * 12, "-----BEGIN RSA " + "PRIVATE KEY",
       "C:" + "\\Users\\someone", "someone@" + "gmail.com", "made by zorblatt", "ZORBLATT_pc"]


@pytest.mark.parametrize("text", BAD)
def test_personal_data_is_found(text):
    assert find_problems(text, {"zorblatt"})


@pytest.mark.parametrize("text", ["alerts@tallowmere.example", "https://a.test/home/x", "zorblatts"])
def test_normal_text_is_not(text):
    assert not find_problems(text, {"zorblatt"})


def test_scan_names_the_commit_but_not_the_value():
    diff = ("commit abcdef1234\nAuthor: x <1+x@users.noreply.github.com>\n+++ b/notes.txt\n+by zorblatt\n"
            "commit 1234567890\nAuthor: x <x@work.example>\n")
    problems = scan(diff, {"zorblatt"})
    assert problems == ["abcdef1, notes.txt: personal name or term",
                        "1234567: the commit doesn't use a GitHub no-reply address"]
