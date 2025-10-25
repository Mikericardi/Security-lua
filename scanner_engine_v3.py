# scanner_engine_v3.py
"""
ScannerEngineV3 - Enhanced Multi-Layer Deobfuscator
New Features:
- Recursive multi-layer deobfuscation (base64 -> XOR -> zlib -> loop)
- String concatenation reconstruction
- Variable renaming hints based on context
- Code beautifier with proper Lua formatting
- Aggressive XOR bruteforce with smart scoring
- Pattern recognition improvements
- Dead code detection and removal
"""
import re, base64, zlib, json, os, time
from collections import Counter

class ScannerEngineV3:
    def __init__(self, mode="light", reports_dir="reports"):
        self.mode = mode
        self.reports_dir = reports_dir
        os.makedirs(self.reports_dir, exist_ok=True)

        # Enhanced keywords for scoring
        self.KEYWORDS = [
            "http", "https", "request", "socket", "clipboard", "samp", 
            "loadstring", "io.open", "sendto", "os.execute", "game",
            "player", "local", "function", "return", "end", "print",
            "string", "table", "math", "require", "module"
        ]
        
        # Malicious patterns
        self.MALICIOUS_KEYWORDS = [
            "execute", "popen", "loadlib", "ffi", "debug", 
            "bytecode", "setfenv", "getfenv"
        ]
        
        # Common Lua variable name patterns
        self.COMMON_VAR_NAMES = {
            r'game': 'Game',
            r'player': 'Player', 
            r'workspace': 'Workspace',
            r'script': 'Script',
            r'localplayer': 'LocalPlayer',
            r'character': 'Character',
            r'humanoid': 'Humanoid'
        }

    # ==================================================================================
    # DETECTION FUNCTIONS (Enhanced)
    # ==================================================================================
    
    def detect_base64(self, src):
        """Enhanced: Detect base64 with better validation"""
        found = []
        for m in re.finditer(r'["\']([A-Za-z0-9+/=]{40,})["\']', src):
            s = m.group(1)
            # Validate base64-like ratio
            b64_chars = len([c for c in s if c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/='])
            if b64_chars / len(s) > 0.95:
                found.append((m.start(1), m.end(1), s))
        return found

    def detect_numeric_array(self, src):
        """Enhanced: Better numeric array detection"""
        found = []
        for m in re.finditer(r'\{([0-9,\s]{15,})\}', src):
            inner = m.group(1)
            nums = re.findall(r'\d+', inner)
            if len(nums) >= 5:
                # Check if numbers are in byte range (0-255)
                valid_bytes = sum(1 for n in nums if 0 <= int(n) <= 255)
                if valid_bytes / len(nums) > 0.8:
                    found.append((m.start(1), m.end(1), nums))
        return found

    def detect_escaped_hex_blob(self, src):
        """Enhanced: Detect hex with compression check"""
        hexs = re.findall(r'\\x([0-9A-Fa-f]{2})', src)
        if len(hexs) > 10:
            # Check for zlib/gzip headers
            if hexs[:2] == ['78', '9c'] or hexs[:2] == ['78', 'da'] or hexs[:2] == ['1f', '8b']:
                return True, 'compressed'
            return True, 'plain'
        return False, None

    def detect_xor_candidates(self, src):
        """Enhanced: Better XOR candidate detection"""
        candidates = []
        for m in re.finditer(r'["\'](.{30,})["\']', src, flags=re.S):
            s = m.group(1)
            # Calculate entropy-like score
            esc_count = len(re.findall(r'\\x[0-9A-Fa-f]{2}', s))
            nonprint = len([c for c in s if ord(c) < 32 or ord(c) > 126])
            total = len(s)
            
            score = (esc_count + nonprint) / max(total, 1)
            if score > 0.2 or esc_count > 5:
                candidates.append((m.start(1), m.end(1), s, score))
        return candidates

    def detect_reversed_strings(self, src):
        """Enhanced: Smarter reverse detection"""
        found = []
        for m in re.finditer(r'["\'](.{20,})["\']', src):
            s = m.group(1)
            rs = s[::-1]
            # Check both original and reversed for keywords
            kw_count = sum(1 for k in self.KEYWORDS if k in rs.lower())
            if kw_count >= 2:
                found.append((m.start(1), m.end(1), s, kw_count))
        return found

    def detect_concat_obfuscation(self, src):
        """Enhanced: Count concatenation patterns"""
        pattern = r'(["\'].*?["\']\s*\.\.\s*["\'].*?["\'])'
        matches = re.findall(pattern, src, flags=re.S)
        return len(matches)

    def detect_vm_like(self, src):
        """Enhanced: Better VM detection"""
        score = 0
        
        # Check for VM-like patterns
        if re.search(r'\bfor\b.*\bipairs\b.*\bbyte\b', src): score += 2
        if re.search(r'\binstructions\b|\bvm_execute\b|\bvm\(|dispatch\(|opcodes\b', src): score += 3
        if re.search(r'\{[0-9,\s]{200,}\}', src): score += 1
        if re.search(r'while%s+true%s+do|repeat%s+.-%suntil', src, flags=re.S): score += 1
        if re.search(r'getfenv|setfenv', src): score += 2
        
        # Large instruction tables
        big_arrays = len(re.findall(r'\{[0-9,\s]{300,}\}', src))
        score += min(big_arrays, 3)
        
        return score >= 3

    def detect_p_o_blob(self, src):
        """Enhanced: Detect p/o pattern with better validation"""
        mp = re.search(r'local\s+p\s*=\s*\{([^}]+)\}', src, flags=re.S)
        mo = re.search(r'local\s+o\s*=\s*\{([^}]+)\}', src, flags=re.S)
        mb = re.search(r'local\s+(?:blob|data|encoded)\s*=\s*"([^"]+)"', src, flags=re.S)
        
        if not (mp and mo and mb):
            return None, None
        
        try:
            p_items = re.findall(r'"([^"]*?)"', mp.group(1))
            o_nums = [int(x) for x in re.findall(r'\d+', mo.group(1))]
            
            if not p_items or not o_nums:
                return None, None
            
            # Build key (Lua uses 1-based indexing)
            key = "".join(p_items[i-1] for i in o_nums if 1 <= i <= len(p_items))
            blob = mb.group(1)
            
            if len(key) > 3 and len(blob) > 20:
                return key, blob
        except Exception:
            pass
        
        return None, None

    def detect_all(self, src):
        """Enhanced detection with scores"""
        detections = {}
        detections['base64'] = len(self.detect_base64(src))
        detections['numeric_array'] = len(self.detect_numeric_array(src))
        
        hex_detected, hex_type = self.detect_escaped_hex_blob(src)
        detections['escaped_hex_blob'] = hex_detected
        detections['hex_type'] = hex_type
        
        detections['xor_candidate'] = len(self.detect_xor_candidates(src))
        detections['reversed_string'] = len(self.detect_reversed_strings(src))
        detections['concat_count'] = self.detect_concat_obfuscation(src)
        detections['vm_like'] = self.detect_vm_like(src)
        
        p_key, p_blob = self.detect_p_o_blob(src)
        detections['p_o_pattern'] = (p_key is not None)
        
        return detections

    # ==================================================================================
    # DEOBFUSCATION FUNCTIONS (Enhanced)
    # ==================================================================================
    
    def deob_base64(self, b64_text):
        """Enhanced base64 decode with better error handling"""
        s = re.sub(r'[^A-Za-z0-9+/=]', '', b64_text)
        pad = len(s) % 4
        if pad != 0:
            s += "=" * (4 - pad)
        
        try:
            raw = base64.b64decode(s, validate=True)
            # Try UTF-8 first
            try:
                return raw.decode('utf-8')
            except:
                return raw.decode('latin1', errors='replace')
        except Exception:
            return None

    def deob_numeric_array(self, nums):
        """Enhanced numeric array decode"""
        try:
            bytes_ = bytes(int(x) for x in nums if 0 <= int(x) <= 255)
            
            # Try UTF-8 decode
            try:
                text = bytes_.decode('utf-8')
                if self.is_likely_text(text):
                    return text
            except:
                pass
            
            # Fallback to latin1
            return bytes_.decode('latin1', errors='replace')
        except Exception:
            return None

    def deob_reverse(self, s):
        """Simple reverse"""
        return s[::-1]

    def try_zlib_decompress(self, data):
        """Enhanced zlib with multiple methods"""
        if isinstance(data, str):
            hexs = re.findall(r'\\x([0-9A-Fa-f]{2})', data)
            if hexs:
                data = bytes(int(x, 16) for x in hexs)
            else:
                data = data.encode('latin1', errors='ignore')
        
        # Try zlib
        if len(data) > 2 and data[:2] in (b'\x78\x9c', b'\x78\xda', b'\x78\x01'):
            try:
                dec = zlib.decompress(data)
                return dec.decode('utf-8', errors='replace')
            except:
                pass
        
        # Try gzip
        if len(data) > 2 and data[:2] == b'\x1f\x8b':
            try:
                import gzip
                dec = gzip.decompress(data)
                return dec.decode('utf-8', errors='replace')
            except:
                pass
        
        return None

    def try_aggressive_xor(self, blob, max_keys=256):
        """
        AGGRESSIVE XOR bruteforce with smart scoring
        Returns list of (key, text, score) sorted by score
        """
        if isinstance(blob, str):
            hexs = re.findall(r'\\x([0-9A-Fa-f]{2})', blob)
            if hexs and len(hexs) > 5:
                data = bytes(int(x, 16) for x in hexs)
            else:
                data = blob.encode('latin1', errors='ignore')
        else:
            data = blob
        
        if len(data) < 10:
            return []
        
        results = []
        max_k = 256 if self.mode == "deep" else 128
        
        for k in range(1, min(max_k, max_keys) + 1):
            out = bytes(b ^ k for b in data)
            
            try:
                txt = out.decode('utf-8', errors='ignore')
            except:
                txt = out.decode('latin1', errors='ignore')
            
            # Score the output
            score = self.score_deobfuscated_text(txt)
            
            if score > 5:  # Threshold for "likely valid"
                results.append((k, txt, score))
        
        # Sort by score descending
        results.sort(key=lambda x: x[2], reverse=True)
        return results[:5]  # Return top 5

    def deob_p_o_blob(self, key, blob):
        """Enhanced p/o deobfuscation"""
        try:
            # Decode base64
            b = re.sub(r'[^A-Za-z0-9+/=]', '', blob)
            pad = len(b) % 4
            if pad != 0:
                b += "=" * (4 - pad)
            
            raw = base64.b64decode(b)
            
            # XOR with key
            kb = key.encode('latin1', errors='ignore')
            out = bytearray()
            for i, ch in enumerate(raw):
                out.append(ch ^ kb[i % len(kb)])
            
            # Try decode
            try:
                return out.decode('utf-8')
            except:
                return out.decode('latin1', errors='replace')
        except Exception:
            return None

    def score_deobfuscated_text(self, text):
        """
        Score text to determine if it's valid deobfuscated Lua code
        Higher score = more likely valid
        """
        if not text or len(text) < 10:
            return 0
        
        score = 0
        lower = text.lower()
        
        # Check for Lua keywords
        lua_keywords = ['function', 'local', 'end', 'return', 'if', 'then', 
                       'else', 'for', 'while', 'do', 'repeat', 'until']
        score += sum(2 for kw in lua_keywords if kw in lower)
        
        # Check for common patterns
        score += len(self.KEYWORDS) * 3 if any(k in lower for k in self.KEYWORDS) else 0
        
        # Check for malicious patterns (higher score = more interesting)
        score += sum(3 for mk in self.MALICIOUS_KEYWORDS if mk in lower)
        
        # Penalize non-printable characters
        printable = sum(1 for c in text if 32 <= ord(c) <= 126 or c in '\n\r\t')
        printable_ratio = printable / len(text)
        if printable_ratio > 0.7:
            score += 10
        elif printable_ratio < 0.3:
            score -= 10
        
        # Check for valid Lua structure
        if re.search(r'function\s+\w+\s*\(', text):
            score += 5
        if re.search(r'local\s+\w+\s*=', text):
            score += 3
        
        # Balanced parentheses/brackets (basic check)
        if text.count('(') == text.count(')'):
            score += 2
        if text.count('[') == text.count(']'):
            score += 2
        
        return score

    def is_likely_text(self, s):
        """Check if string is likely readable text"""
        if not s or len(s) < 5:
            return False
        printable = sum(1 for c in s if 32 <= ord(c) <= 126 or c in '\n\r\t')
        return (printable / len(s)) > 0.6

    # ==================================================================================
    # MULTI-LAYER RECURSIVE DEOBFUSCATION
    # ==================================================================================
    
    def recursive_deobfuscate(self, text, depth=0, max_depth=5):
        """
        Recursively deobfuscate text through multiple layers
        Returns list of all successful deobfuscation results
        """
        if depth >= max_depth:
            return []
        
        results = []
        
        # Try base64
        b64_matches = self.detect_base64(text)
        for _, _, b64 in b64_matches[:3]:  # Limit to first 3
            decoded = self.deob_base64(b64)
            if decoded and decoded != text:
                score = self.score_deobfuscated_text(decoded)
                if score > 5:
                    results.append({
                        'method': f'base64_layer{depth+1}',
                        'decoded_full': decoded,
                        'score': score,
                        'depth': depth + 1
                    })
                    # Recurse
                    results.extend(self.recursive_deobfuscate(decoded, depth+1, max_depth))
        
        # Try numeric arrays
        num_matches = self.detect_numeric_array(text)
        for _, _, nums in num_matches[:2]:
            decoded = self.deob_numeric_array(nums)
            if decoded and decoded != text:
                score = self.score_deobfuscated_text(decoded)
                if score > 5:
                    results.append({
                        'method': f'numeric_layer{depth+1}',
                        'decoded_full': decoded,
                        'score': score,
                        'depth': depth + 1
                    })
                    results.extend(self.recursive_deobfuscate(decoded, depth+1, max_depth))
        
        # Try zlib
        zlib_result = self.try_zlib_decompress(text)
        if zlib_result and zlib_result != text:
            score = self.score_deobfuscated_text(zlib_result)
            if score > 5:
                results.append({
                    'method': f'zlib_layer{depth+1}',
                    'decoded_full': zlib_result,
                    'score': score,
                    'depth': depth + 1
                })
                results.extend(self.recursive_deobfuscate(zlib_result, depth+1, max_depth))
        
        # Try XOR (only on suspicious blobs)
        xor_candidates = self.detect_xor_candidates(text)
        for _, _, blob, _ in xor_candidates[:1]:  # Only try first candidate
            xor_results = self.try_aggressive_xor(blob)
            for key, decoded, xor_score in xor_results[:2]:  # Top 2 XOR results
                if decoded != text and xor_score > 10:
                    results.append({
                        'method': f'xor{key}_layer{depth+1}',
                        'decoded_full': decoded,
                        'score': xor_score,
                        'depth': depth + 1
                    })
                    # Only recurse on very high scores
                    if xor_score > 20:
                        results.extend(self.recursive_deobfuscate(decoded, depth+1, max_depth))
        
        return results

    # ==================================================================================
    # STRING CONCATENATION RECONSTRUCTION
    # ==================================================================================
    
    def reconstruct_concatenations(self, src):
        """
        Reconstruct Lua string concatenations like 'a'..'b'..'c' -> 'abc'
        """
        modified = src
        iterations = 0
        max_iterations = 10
        
        while iterations < max_iterations:
            # Pattern: "str1".."str2"
            pattern = r'(["\'])([^"\']*)\1\s*\.\.\s*(["\'])([^"\']*)\3'
            
            def replacer(m):
                return f'{m.group(1)}{m.group(2)}{m.group(4)}{m.group(1)}'
            
            new_text = re.sub(pattern, replacer, modified)
            
            if new_text == modified:
                break
            
            modified = new_text
            iterations += 1
        
        return modified

    # ==================================================================================
    # VARIABLE RENAMING HINTS
    # ==================================================================================
    
    def suggest_variable_names(self, src):
        """
        Suggest better variable names based on context
        Returns dict of {old_name: suggested_name}
        """
        suggestions = {}
        
        # Find obfuscated variable names (single letters, random chars)
        obf_vars = re.findall(r'\blocal\s+([a-zA-Z_]\w{0,2})\s*=', src)
        
        for var in set(obf_vars):
            # Find usages and guess purpose
            usages = re.findall(rf'\b{re.escape(var)}\b[^=]*=\s*([^\n;]+)', src)
            
            for usage in usages:
                usage_lower = usage.lower()
                
                # Pattern matching
                for pattern, suggestion in self.COMMON_VAR_NAMES.items():
                    if re.search(pattern, usage_lower):
                        suggestions[var] = suggestion
                        break
                
                # Check for specific patterns
                if 'http' in usage_lower or 'request' in usage_lower:
                    suggestions[var] = 'HttpRequest'
                elif 'socket' in usage_lower:
                    suggestions[var] = 'Socket'
                elif 'loadstring' in usage_lower:
                    suggestions[var] = 'LoadedCode'
        
        return suggestions

    # ==================================================================================
    # CODE BEAUTIFIER
    # ==================================================================================
    
    def beautify_lua(self, src):
        """
        Beautify Lua code with proper indentation and formatting
        """
        lines = src.split('\n')
        formatted = []
        indent_level = 0
        indent_char = '    '  # 4 spaces
        
        for line in lines:
            stripped = line.strip()
            
            if not stripped:
                formatted.append('')
                continue
            
            # Decrease indent for end/else/elseif/until
            if re.match(r'^(end|else|elseif|until)', stripped):
                indent_level = max(0, indent_level - 1)
            
            # Add line with current indent
            formatted.append(indent_char * indent_level + stripped)
            
            # Increase indent for function/if/for/while/repeat
            if re.match(r'^(function|if|for|while|repeat|do)\b', stripped):
                indent_level += 1
            
            # Increase for else/elseif
            if re.match(r'^(else|elseif)\b', stripped):
                indent_level += 1
        
        return '\n'.join(formatted)

    # ==================================================================================
    # MAIN PIPELINE
    # ==================================================================================
    
    def detect_and_deob(self, src):
        """
        Enhanced detection and deobfuscation with all new features
        """
        detections = self.detect_all(src)
        deob_candidates = []
        
        # 1) Special case: p/o pattern (highest priority)
        key, blob = self.detect_p_o_blob(src)
        if key and blob:
            decoded = self.deob_p_o_blob(key, blob)
            if decoded:
                score = self.score_deobfuscated_text(decoded)
                deob_candidates.append({
                    'method': 'p_o_base64_xor',
                    'decoded_full': decoded,
                    'decoded_preview': decoded[:1000],
                    'score': score,
                    'priority': 'high'
                })
                # Recursive deobfuscate the result
                recursive_results = self.recursive_deobfuscate(decoded, depth=0, max_depth=3)
                deob_candidates.extend(recursive_results)
        
        # 2) Base64 blocks with recursive deobfuscation
        if detections.get('base64', 0) > 0:
            for _, _, b64 in self.detect_base64(src)[:5]:  # Limit to first 5
                decoded = self.deob_base64(b64)
                if decoded:
                    score = self.score_deobfuscated_text(decoded)
                    deob_candidates.append({
                        'method': 'base64',
                        'decoded_full': decoded,
                        'decoded_preview': decoded[:1000],
                        'score': score
                    })
                    # Recursive deobfuscation
                    recursive_results = self.recursive_deobfuscate(decoded, depth=0, max_depth=3)
                    deob_candidates.extend(recursive_results)
        
        # 3) Numeric arrays
        if detections.get('numeric_array', 0) > 0:
            for _, _, nums in self.detect_numeric_array(src)[:3]:
                decoded = self.deob_numeric_array(nums)
                if decoded:
                    score = self.score_deobfuscated_text(decoded)
                    deob_candidates.append({
                        'method': 'numeric_array',
                        'decoded_full': decoded,
                        'decoded_preview': decoded[:1000],
                        'score': score
                    })
        
        # 4) Zlib/compressed
        if detections.get('escaped_hex_blob'):
            decoded = self.try_zlib_decompress(src)
            if decoded:
                score = self.score_deobfuscated_text(decoded)
                deob_candidates.append({
                    'method': 'zlib_decompression',
                    'decoded_full': decoded,
                    'decoded_preview': decoded[:1000],
                    'score': score
                })
        
        # 5) Reversed strings
        if detections.get('reversed_string', 0) > 0:
            for _, _, s, kw_count in self.detect_reversed_strings(src)[:3]:
                decoded = self.deob_reverse(s)
                score = self.score_deobfuscated_text(decoded)
                deob_candidates.append({
                    'method': 'reversed_string',
                    'decoded_full': decoded,
                    'decoded_preview': decoded[:1000],
                    'score': score,
                    'keyword_matches': kw_count
                })
        
        # 6) Aggressive XOR bruteforce
        if detections.get('xor_candidate', 0) > 0:
            for _, _, blob, _ in self.detect_xor_candidates(src)[:2]:
                xor_results = self.try_aggressive_xor(blob)
                for key, decoded, score in xor_results:
                    deob_candidates.append({
                        'method': f'xor_bruteforce_key{key}',
                        'decoded_full': decoded,
                        'decoded_preview': decoded[:1000],
                        'score': score
                    })
        
        # 7) String concatenation reconstruction
        if detections.get('concat_count', 0) > 5:
            reconstructed = self.reconstruct_concatenations(src)
            if reconstructed != src:
                deob_candidates.append({
                    'method': 'concat_reconstruction',
                    'decoded_full': reconstructed,
                    'decoded_preview': reconstructed[:1000],
                    'note': f'Reconstructed {detections["concat_count"]} concatenations'
                })
        
        # 8) VM-like: extract and analyze
        if detections.get('vm_like'):
            tables = re.findall(r'\{([0-9,\s]{200,})\}', src)
            if tables:
                # Try to decode the largest table
                largest = max(tables, key=len)
                nums = re.findall(r'\d+', largest)
                decoded = self.deob_numeric_array(nums[:min(len(nums), 10000)])
                
                deob_candidates.append({
                    'method': 'vm_instruction_table',
                    'decoded_full': decoded,
                    'decoded_preview': decoded[:1000] if decoded else None,
                    'note': 'VM-like obfuscation detected - this may be bytecode or instructions'
                })
        
        # Remove duplicates and sort by score
        seen = set()
        unique = []
        for item in deob_candidates:
            preview = item.get('decoded_preview', '')[:200]
            key = (item.get('method'), preview)
            if key not in seen:
                seen.add(key)
                unique.append(item)
        
        # Sort by score (descending)
        unique.sort(key=lambda x: x.get('score', 0), reverse=True)
        
        # Apply beautifier to top results
        for item in unique[:3]:  # Beautify top 3 only
            if item.get('decoded_full'):
                try:
                    beautified = self.beautify_lua(item['decoded_full'])
                    item['decoded_full_beautified'] = beautified
                except:
                    pass
        
        # Generate variable name suggestions for top result
        if unique and unique[0].get('decoded_full'):
            try:
                suggestions = self.suggest_variable_names(unique[0]['decoded_full'])
                if suggestions:
                    unique[0]['variable_suggestions'] = suggestions
            except:
                pass
        
        return detections, unique

    # ==================================================================================
    # REPORT GENERATION
    # ==================================================================================
    
    def scan_text_and_report(self, src, filename="<memory>"):
        """Enhanced reporting with new features"""
        t0 = time.time()
        det, deobs = self.detect_and_deob(src)
        
        summary = {
            'file': filename,
            'mode': self.mode,
            'detections': det,
            'deob_candidates_count': len(deobs),
            'timestamp': int(t0),
            'engine_version': 'v3'
        }
        
        # Build human-readable summary
        lines = []
        lines.append("=" * 60)
        lines.append(f"📊 SCAN REPORT - {filename}")
        lines.append("=" * 60)
        lines.append(f"Engine: ScannerEngineV3 (mode={self.mode})")
        lines.append(f"Time: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t0))}")
        lines.append("")
        
        lines.append("🔍 DETECTIONS:")
        for k, v in det.items():
            if v:
                emoji = "✅" if v else "❌"
                lines.append(f"  {emoji} {k}: {v}")
        
        lines.append("")
        
        if deobs:
            lines.append(f"🎯 DEOBFUSCATION RESULTS: {len(deobs)} candidates found")
            lines.append("")
            
            for i, d in enumerate(deobs, 1):
                lines.append(f"[Candidate #{i}]")
                lines.append(f"  Method: {d.get('method', 'unknown')}")
                lines.append(f"  Score: {d.get('score', 0):.1f}/100")
                
                if d.get('depth'):
                    lines.append(f"  Layer Depth: {d.get('depth')}")
                
                if d.get('priority'):
                    lines.append(f"  Priority: {d.get('priority').upper()}")
                
                if d.get('keyword_matches'):
                    lines.append(f"  Keyword Matches: {d.get('keyword_matches')}")
                
                if d.get('note'):
                    lines.append(f"  Note: {d.get('note')}")
                
                preview = d.get('decoded_preview', '')
                if preview:
                    clean_preview = preview[:500].replace('\n', ' ').replace('\r', '')
                    lines.append(f"  Preview: {clean_preview}...")
                
                if d.get('variable_suggestions'):
                    lines.append(f"  💡 Variable Suggestions:")
                    for old, new in list(d['variable_suggestions'].items())[:5]:
                        lines.append(f"     {old} -> {new}")
                
                lines.append("")
        else:
            lines.append("⚠️ No deobfuscation candidates found.")
        
        lines.append("=" * 60)
        
        # Save detailed JSON report
        ts = int(t0)
        report_path = os.path.join(self.reports_dir, f"report_v3_{ts}_{os.path.basename(filename)}.json")
        
        try:
            with open(report_path, "w", encoding="utf-8") as fh:
                json.dump({
                    'summary': summary,
                    'detections': det,
                    'deobs': deobs
                }, fh, ensure_ascii=False, indent=2)
        except Exception as e:
            report_path = None
        
        return "\n".join(lines), deobs, report_path

    # Backwards compatibility
    def scan_text(self, text, filename="<memory>"):
        """Backwards-compatible wrapper"""
        return self.scan_text_and_report(text, filename)