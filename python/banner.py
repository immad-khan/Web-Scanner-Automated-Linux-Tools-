import subprocess

def banner_grab(ip, port):
    try:
        result = subprocess.run(
            ['ncat', ip, str(port), '-w', '5'],
            input='',
            capture_output=True,
            text=True,
            timeout=10
        )
        return result.stdout.strip() or "No banner returned"
    except Exception as e:
        return f"Error grabbing banner: {e}"
