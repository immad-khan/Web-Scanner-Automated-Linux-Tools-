import whois

def lookup_domain(domain):
    try:
        w = whois.whois(domain)
        return w.text if hasattr(w, 'text') else str(w)
    except Exception as e:
        return f"⚠️ Error fetching WHOIS data: {str(e)}"
