"""Read a dedicated OpenAI API project's daily costs and compare a local estimate."""

import argparse
from datetime import date, datetime, timezone
from decimal import Decimal
import json
import os
import re
import urllib.parse
import urllib.request
from urllib.error import HTTPError


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("Billing API redirect refused")


def fetch(params):
    key = os.environ.get("OPENAI_ADMIN_KEY")
    if not key:
        raise ValueError("OPENAI_ADMIN_KEY is required for live project billing")
    url = "https://api.openai.com/v1/organization/costs?" + urllib.parse.urlencode(params)
    request = urllib.request.Request(url, headers={"Authorization": "Bearer " + key})
    with urllib.request.build_opener(NoRedirect).open(request, timeout=20) as response:
        return json.loads(response.read(4 * 1024 * 1024), parse_float=Decimal)


def compare(project, day, micros, read=fetch):
    if not re.fullmatch(r"proj_[a-zA-Z0-9_-]+", project) or micros < 0:
        raise ValueError("Expected a proj_ ID and a nonnegative microdollar estimate")
    start = int(datetime(day.year, day.month, day.day, tzinfo=timezone.utc).timestamp())
    if day >= datetime.now(timezone.utc).date():
        raise ValueError("Select a completed UTC day")
    params = dict(start_time=start, end_time=start + 86400, project_ids=project,
                  group_by="project_id", bucket_width="1d")
    total = Decimal(0)
    count = 0
    pages = set()
    while True:
        response = read(params.copy())
        for bucket in response["data"]:
            if (bucket["start_time"], bucket["end_time"]) != (start, start + 86400):
                raise ValueError("Unexpected billing period")
            for result in bucket["results"]:
                amount = result["amount"]
                if result["project_id"] != project or amount["currency"] != "usd":
                    raise ValueError("Unexpected project or currency")
                value = Decimal(str(amount["value"]))
                if not value.is_finite():
                    raise ValueError("Invalid amount")
                total += value
                count += 1
        if response["has_more"] is False:
            break
        page = response["next_page"]
        if not page or page in pages or len(pages) >= 100:
            raise ValueError("Invalid or excessive billing pagination")
        pages.add(page)
        params["page"] = page
    if not count:
        raise ValueError("No cost records. Cannot confirm a zero charge.")
    estimate = Decimal(micros) / 1_000_000
    return {"utc_day": str(day), "project": project, "reported_usd": str(total),
            "estimated_usd": str(estimate), "difference_usd": str(total - estimate)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project")
    parser.add_argument("day", type=date.fromisoformat)
    parser.add_argument("estimated_usd_micros", type=int)
    args = parser.parse_args()
    try:
        print(json.dumps(compare(args.project, args.day, args.estimated_usd_micros)))
    except HTTPError as error:
        parser.error(f"Billing API returned HTTP {error.code}")
    except (ValueError, KeyError, OSError, ArithmeticError, TypeError) as error:
        parser.error(str(error))
