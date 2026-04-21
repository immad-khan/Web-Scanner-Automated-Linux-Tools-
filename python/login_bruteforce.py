import subprocess

def run_hatch_login_test(url, login_wordlist, username_list, password_list):
    """
    Uses Hatch to brute-force login forms and checks if weak credentials work.
    
    Parameters:
        url (str): The URL of the login page
        login_wordlist (str): Path to a wordlist for form fuzzing (optional)
        username_list (str): Path to a username list
        password_list (str): Path to a password list

    Returns:
        str: A message indicating whether the login form is protected or weak
    """
    command = [
        "hatch", "-u", url,
        "-U", username_list,
        "-P", password_list,
        "--method", "POST"
    ]

    if login_wordlist:
        command += ["-w", login_wordlist]

    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=120)
        output = result.stdout

        if "Valid login" in output or "Success" in output:
            return "\u26a0\ufe0f Weak login credentials accepted!\n" + output
        elif "No valid credentials" in output or "Protected" in output:
            return "\u2705 Login form protected. No weak credentials worked."
        else:
            return "\u2139\ufe0f Login test completed. Analyze output for more insights.\n" + output

    except Exception as e:
        return f"\u274c Error running Hatch login brute force: {e}"

# Example usage in main:
# hatch_result = run_hatch_login_test(url, None, "usernames.txt", "passwords.txt")
# write_file(f"{project_dir}/hatch_login_test.txt", hatch_result)
