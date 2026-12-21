import os
import subprocess
import shlex
import re
import socket
from typing import Optional, List, Dict, Any

def validate_ip(ip: str) -> bool:
    """Validate IP address format."""
    try:
        socket.inet_aton(ip)
        return True
    except socket.error:
        return False

def validate_domain(domain: str) -> bool:
    """Validate domain name format."""
    domain_pattern = re.compile(
        r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$'
    )
    return bool(domain_pattern.match(domain)) and len(domain) <= 253

def sanitize_options(options: str) -> str:
    """Sanitize nmap options to prevent command injection."""
    # Allow only specific safe characters and nmap options
    allowed_chars = re.compile(r'^[a-zA-Z0-9\-\s\.\,\/\:]+$')
    
    if not allowed_chars.match(options):
        raise ValueError("Invalid characters in nmap options")
    
    # Define allowed nmap options (whitelist approach)
    allowed_options = {
        '-sS', '-sT', '-sU', '-sY', '-sN', '-sF', '-sX', '-sA', '-sW', '-sM',
        '-sV', '-sC', '-A', '-O', '-F', '-r', '--top-ports', '-p', '-Pn', '-n',
        '--script', '--script-args', '-T0', '-T1', '-T2', '-T3', '-T4', '-T5',
        '--min-rate', '--max-rate', '--min-parallelism', '--max-parallelism',
        '-oN', '-oX', '-oG', '-v', '-vv', '-d', '--reason', '--open', '--packet-trace'
    }
    
    # Parse options and validate each one
    option_parts = options.split()
    validated_parts = []
    
    i = 0
    while i < len(option_parts):
        part = option_parts[i]
        
        # Check if it's a recognized option
        if part in allowed_options:
            validated_parts.append(part)
            # Some options take parameters
            if part in ['-p', '--top-ports', '--script', '--script-args', '--min-rate', '--max-rate', '-T']:
                if i + 1 < len(option_parts):
                    validated_parts.append(option_parts[i + 1])
                    i += 1
        elif part.startswith('-T') and len(part) == 3 and part[2].isdigit():
            # Handle -T0 through -T5
            validated_parts.append(part)
        else:
            # Log suspicious options but don't fail completely
            print(f"Warning: Skipping potentially unsafe option: {part}")
        
        i += 1
    
    return ' '.join(validated_parts)

def check_nmap_installed() -> bool:
    """Check if nmap is installed and accessible."""
    try:
        result = subprocess.run(['nmap', '--version'], 
                              capture_output=True, 
                              text=True, 
                              timeout=5)
        return result.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError, subprocess.SubprocessError):
        return False

def get_nmap_safe(options: str, target: str, timeout: int = 300) -> Dict[str, Any]:
    """
    Secure nmap scanner with proper validation and error handling.
    
    Args:
        options: Nmap options (will be validated)
        target: IP address or domain to scan
        timeout: Maximum time to wait for scan completion
    
    Returns:
        Dictionary containing scan results and metadata
    """
    result = {
        'success': False,
        'output': '',
        'error': '',
        'command': '',
        'target': target,
        'options': options
    }
    
    try:
        # Check if nmap is installed
        if not check_nmap_installed():
            result['error'] = "Nmap is not installed or not accessible"
            return result
        
        # Validate target
        if not (validate_ip(target) or validate_domain(target)):
            result['error'] = f"Invalid target: {target}"
            return result
        
        # Sanitize options
        try:
            clean_options = sanitize_options(options)
        except ValueError as e:
            result['error'] = f"Invalid options: {str(e)}"
            return result
        
        # Build command safely
        cmd_parts = ['nmap'] + clean_options.split() + [target]
        result['command'] = ' '.join(cmd_parts)
        
        # Execute command with timeout and proper security
        process = subprocess.run(
            cmd_parts,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False  # Don't raise exception on non-zero exit
        )
        
        result['output'] = process.stdout
        result['error'] = process.stderr
        result['return_code'] = process.returncode
        result['success'] = process.returncode == 0
        
        return result
        
    except subprocess.TimeoutExpired:
        result['error'] = f"Nmap scan timed out after {timeout} seconds"
        return result
    except subprocess.SubprocessError as e:
        result['error'] = f"Subprocess error: {str(e)}"
        return result
    except Exception as e:
        result['error'] = f"Unexpected error: {str(e)}"
        return result

def get_nmap_simple(options: str, target: str) -> str:
    """
    Simplified interface that returns just the output string (for backward compatibility).
    
    Args:
        options: Nmap options
        target: IP address or domain to scan
    
    Returns:
        Nmap output as string, or error message
    """
    result = get_nmap_safe(options, target)
    
    if result['success']:
        return result['output']
    else:
        return f"Error: {result['error']}"

def get_nmap(options: str, target: str) -> str:
    """Backward-compatible interface returning Nmap output as a string.

    Delegates to get_nmap_simple() so callers such as main.py can use the
    original get_nmap(options, target) signature.
    """
    return get_nmap_simple(options, target)

# Example usage and testing
def test_nmap_scanner():
    """Test the nmap scanner with various inputs."""
    
    print("Testing MADNESS 3.0 Nmap Scanner...")
    print("=" * 50)
    
    # Test cases
    test_cases = [
        ("-F", "scanme.nmap.org"),  # Safe test target
        ("-sV --top-ports 100", "scanme.nmap.org"),
        ("-A", "127.0.0.1"),  # Localhost scan
    ]
    
    for options, target in test_cases:
        print(f"\nTesting: nmap {options} {target}")
        print("-" * 40)
        
        result = get_nmap_safe(options, target)
        
        if result['success']:
            print("✅ Scan completed successfully")
            print(f"Command: {result['command']}")
            print("Output:")
            print(result['output'][:500] + "..." if len(result['output']) > 500 else result['output'])
        else:
            print("❌ Scan failed")
            print(f"Error: {result['error']}")

# Advanced scanning functions for MADNESS 3.0
def quick_scan(target: str) -> Dict[str, Any]:
    """Perform a quick port scan."""
    return get_nmap_safe("-F", target)

def service_scan(target: str) -> Dict[str, Any]:
    """Perform service version detection."""
    return get_nmap_safe("-sV", target)

def vuln_scan(target: str) -> Dict[str, Any]:
    """Perform vulnerability scanning."""
    return get_nmap_safe("--script vuln", target)

def stealth_scan(target: str) -> Dict[str, Any]:
    """Perform stealth SYN scan."""
    return get_nmap_safe("-sS -T2", target)

def comprehensive_scan(target: str) -> Dict[str, Any]:
    """Perform comprehensive scan with multiple techniques."""
    return get_nmap_safe("-A -T4", target)

if __name__ == "__main__":
    # Example usage
    print("MADNESS 3.0 - Nmap Scanner Module")
    print("=" * 40)
    
    # Test with a safe target
    target = "scanme.nmap.org"
    options = "-F"
    
    print(f"Scanning {target} with options: {options}")
    result = get_nmap_safe(options, target)
    
    if result['success']:
        print("Scan Results:")
        print(result['output'])
    else:
        print(f"Scan Error: {result['error']}")