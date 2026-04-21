from tld import get_tld

def get_domain_name(url):
    try:
        domain = get_tld(url, as_object=True)
        return domain.fld
    except Exception as e:
        return f"Error extracting domain: {str(e)}"
