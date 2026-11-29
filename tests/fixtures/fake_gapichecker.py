"""Offline stand-in for GapiChecker (gmaps.rb) used by the tests.

Prints exactly the same text layout and ANSI colours as the real tool, so the bundled template
can be tested without Ruby or any request to Google. A key ending in "1" is "vulnerable" for a fixed
set of APIs; any other key is reported as not vulnerable everywhere.
"""

import sys

APIS = [
    ("APIKey Google Apis Consumersearch 5$ Per 1000 Request", "https://www.googleapis.com/customsearch/v1?key={k}"),
    ("APIKey Staticmap $2 Per 1000 Request", "https://maps.googleapis.com/maps/api/staticmap?key={k}"),
    ("APIKey Streetview $7 Per 1000 Request", "https://maps.googleapis.com/maps/api/streetview?key={k}"),
    ("APIKey Direction $10 Per 1000 Request", "https://maps.googleapis.com/maps/api/directions/json?key={k}"),
    ("APIKey Geocode $10 Per 1000 Request", "https://maps.googleapis.com/maps/api/geocode/json?key={k}"),
    ("APIKey Distance Matrix $10 Per 1000 Request", "https://maps.googleapis.com/maps/api/distancematrix/json?key={k}"),
    ("APIKey Find Place From Text $17 Per 1000 Request", "https://maps.googleapis.com/maps/api/place/findplacefromtext/json?key={k}"),
    ("APIKey Autocomplate $3 Per 1000 Request", "https://maps.googleapis.com/maps/api/place/autocomplete/json?key={k}"),
    ("APIKey Elevation $5 Per 1000 Request", "https://maps.googleapis.com/maps/api/elevation/json?key={k}"),
    ("APIKey Timezone $5 Per 1000 Request", "https://maps.googleapis.com/maps/api/timezone/json?key={k}"),
    ("APIKey Nearest Roards $10 Per 1000 Request", "https://roads.googleapis.com/v1/nearestRoads?key={k}"),
    ("APIKey Geolocation $5 Per 1000 Request", "https://www.googleapis.com/geolocation/v1/geolocate?key={k}"),
    ("APIKey Route to Traveled $10 Per 1000 Request", "https://roads.googleapis.com/v1/snapToRoads?key={k}"),
    ("APIKey Speed Limit Roads $20 Per 1000 Request", "https://roads.googleapis.com/v1/speedLimits?key={k}"),
    ("APIKey Place Detail $17 Per 1000 Request", "https://maps.googleapis.com/maps/api/place/details/json?key={k}"),
    ("APIKey Nearby Search-Place $32 Per 1000 Request", "https://maps.googleapis.com/maps/api/place/nearbysearch/json?key={k}"),
    ("APIKey Text Search-Place $32 Per 1000 Request", "https://maps.googleapis.com/maps/api/place/textsearch/json?key={k}"),
    ("APIKey Place Photo $7 Per 1000 Request", "https://maps.googleapis.com/maps/api/place/photo?key={k}"),
    ("APIKey Query Auto Complate 5$ Per 1000 Request", "https://maps.googleapis.com/maps/api/place/queryautocomplete/json?key={k}"),
    ("APIKey Place Embed 5$ Per 1000 Request", "https://www.google.com/maps/embed/v1/place?q=Seattle&key={k}"),
]
VULNERABLE = {2, 5, 15, 17, 20}  # Staticmap, Geocode, Place Detail, Text Search, Place Embed

RED, YELLOW, RESET = "\033[0;31;49m", "\033[0;33;49m", "\033[0m"

print(RED + "\n  GMAPS API CHECKER (fake)\n            coded : [test]\n" + RESET)
sys.stdout.write("Enter You Google Maps API Key : ")
key = sys.stdin.readline().strip()
print("\n")
for i, (title, url) in enumerate(APIS, 1):
    print(f"{i}. {title}")
    if key.endswith("1") and i in VULNERABLE:
        target = url.format(k=key)
        if i == 20:
            print(YELLOW + f"Vulnerable => PoC <iframe width='600' height='450' frameborder='0' style='border:0' src='{target}'allowfullscreen></iframe>" + RESET)
        else:
            print(YELLOW + f"Vulnerable => {target}" + RESET)
    else:
        print(RED + "Not Vulnerable" + RESET)
    print()
