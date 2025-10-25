#!/usr/bin/env python3
# lua_scanner_bot_ultimate.py
"""
ULTIMATE VERSION: Combines Security (V1) + Enhanced Features (V3)
- Multi-layer recursive deobfuscation
- Smart scoring & beautifier
- Rate limiting & security validation
- Audit logging
- Timeout protection
"""
import os
import io
import json
import asyncio
import logging
import hashlib
import signal
import re
from collections import defaultdict
from datetime import datetime, timedelta
from dotenv import load_dotenv
import discord
from discord.ext import commands

# Load environment
load_dotenv()
TOKEN = os.getenv("DISCORD_TOKEN")
SCAN_MODE = os.getenv("SCAN_MODE", "deep")
ALLOWED_CHANNEL = os.getenv("ALLOWED_CHANNEL_ID")

if not TOKEN:
    raise RuntimeError("DISCORD_TOKEN not found in .env")

# Import V3 engine (enhanced features)
try:
    from scanner_engine_v3 import ScannerEngineV3
except Exception as e:
    raise RuntimeError("Failed to import scanner_engine_v3: " + str(e))

# ============================================================================
# SECURITY CONFIGURATION
# ============================================================================
MAX_FILE_SIZE = 5_000_000          # 5 MB
MAX_FILES_PER_USER_HOUR = 5
MAX_FILES_PER_USER_DAY = 20
SCAN_TIMEOUT = 45                  # 45 seconds for deep scans
MAX_DEOB_SEND = 3
MAX_DEOB_BYTES = 300_000

# Dangerous patterns
DANGEROUS_PATTERNS = [
    (r'os\.execute\s*\(', "System command execution"),
    (r'io\.popen\s*\(', "Process spawning"),
    (r'require\s*\(\s*["\']ffi["\']', "FFI library access"),
    (r'debug\.getinfo', "Debug introspection"),
    (r'loadfile\s*\(', "File loading"),
    (r'dofile\s*\(', "File execution"),
]

# ============================================================================
# LOGGING
# ============================================================================
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('ultimate_bot.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("ultimate_lua_scanner")

AUDIT_LOG = "scan_audit.log"

def audit_log(event_type, user_id, username, data):
    """Security audit log"""
    entry = {
        'timestamp': datetime.utcnow().isoformat(),
        'event': event_type,
        'user_id': str(user_id),
        'username': username,
        'data': data
    }
    try:
        with open(AUDIT_LOG, 'a', encoding='utf-8') as f:
            f.write(json.dumps(entry) + '\n')
    except Exception as e:
        logger.error(f"Audit log failed: {e}")

# ============================================================================
# RATE LIMITER
# ============================================================================
class RateLimiter:
    def __init__(self):
        self.hourly = defaultdict(list)
        self.daily = defaultdict(list)
    
    def check_limit(self, user_id):
        now = datetime.utcnow()
        user_id = str(user_id)
        
        hour_ago = now - timedelta(hours=1)
        day_ago = now - timedelta(days=1)
        
        self.hourly[user_id] = [ts for ts in self.hourly[user_id] if ts > hour_ago]
        self.daily[user_id] = [ts for ts in self.daily[user_id] if ts > day_ago]
        
        if len(self.hourly[user_id]) >= MAX_FILES_PER_USER_HOUR:
            return False, f"⏱️ Rate limit: Max {MAX_FILES_PER_USER_HOUR} files/hour"
        
        if len(self.daily[user_id]) >= MAX_FILES_PER_USER_DAY:
            return False, f"⏱️ Rate limit: Max {MAX_FILES_PER_USER_DAY} files/day"
        
        return True, "OK"
    
    def record(self, user_id):
        now = datetime.utcnow()
        user_id = str(user_id)
        self.hourly[user_id].append(now)
        self.daily[user_id].append(now)

rate_limiter = RateLimiter()

# ============================================================================
# SECURITY VALIDATION
# ============================================================================
def validate_file_security(content, filename):
    """Validate file for security threats"""
    warnings = []
    risk_level = "low"
    
    # Check dangerous patterns
    for pattern, description in DANGEROUS_PATTERNS:
        matches = len(list(re.finditer(pattern, content, re.IGNORECASE)))
        if matches > 0:
            warnings.append(f"⚠️ {description} detected ({matches}x)")
            risk_level = "high"
    
    # Check obfuscation density
    if len(content) > 0:
        escaped = len(re.findall(r'\\x[0-9A-Fa-f]{2}', content))
        escape_ratio = escaped / len(content)
        
        if escape_ratio > 0.3:
            warnings.append(f"⚠️ High obfuscation: {escape_ratio*100:.1f}%")
            if risk_level == "low":
                risk_level = "medium"
        
        # Very long lines
        lines = content.split('\n')
        max_line = max(len(line) for line in lines) if lines else 0
        if max_line > 10000:
            warnings.append(f"⚠️ Extremely long line: {max_line} chars")
            if risk_level == "low":
                risk_level = "medium"
    
    return True, risk_level, warnings

def calculate_hash(content):
    """SHA256 hash"""
    return hashlib.sha256(content.encode('utf-8', errors='ignore')).hexdigest()

# ============================================================================
# TIMEOUT PROTECTION
# ============================================================================
class TimeoutError(Exception):
    pass

async def safe_scan_timeout(engine, content, filename, timeout=SCAN_TIMEOUT):
    """Scan with timeout protection"""
    loop = asyncio.get_running_loop()
    
    try:
        result = await asyncio.wait_for(
            loop.run_in_executor(None, engine.scan_text_and_report, content, filename),
            timeout=timeout
        )
        return result
    except asyncio.TimeoutError:
        logger.warning(f"Timeout: {filename}")
        return None, [], None

# ============================================================================
# DISCORD BOT SETUP
# ============================================================================
intents = discord.Intents.default()
intents.message_content = True
bot = commands.Bot(command_prefix="!", intents=intents)

# Initialize V3 engine
engine = ScannerEngineV3(mode=SCAN_MODE)

logger.info(f"🚀 ULTIMATE Bot initialized")
logger.info(f"⚡ Engine: V3 (Multi-layer + Beautifier)")
logger.info(f"🔒 Security: Rate limiting + Validation")
logger.info(f"⚙️ Mode: {SCAN_MODE}")

# ============================================================================
# HELPER FUNCTIONS
# ============================================================================
def create_embed(filename, detections, deobs_count, risk_level="low"):
    """Create result embed"""
    colors = {"low": discord.Color.green(), "medium": discord.Color.orange(), "high": discord.Color.red()}
    
    embed = discord.Embed(
        title=f"📊 Scan Results: {filename}",
        color=colors.get(risk_level, discord.Color.blue()),
        description=f"Found **{deobs_count}** deobfuscation candidates"
    )
    
    # Risk level
    risk_emoji = {"low": "🟢", "medium": "🟡", "high": "🔴"}
    embed.add_field(
        name="🛡️ Risk Level",
        value=f"{risk_emoji.get(risk_level, '⚪')} **{risk_level.upper()}**",
        inline=True
    )
    
    # Detection summary
    detection_text = []
    for key, value in detections.items():
        if value and value not in [False, 0]:
            detection_text.append(f"✅ **{key}**: {value}")
    
    if detection_text:
        embed.add_field(
            name="🔍 Detected Methods",
            value="\n".join(detection_text[:8]),
            inline=False
        )
    
    embed.set_footer(text=f"Engine: V3 Ultimate | Mode: {SCAN_MODE}")
    return embed

def format_candidate(candidate, index):
    """Format candidate info"""
    method = candidate.get('method', 'unknown')
    score = candidate.get('score', 0)
    depth = candidate.get('depth', 0)
    
    if score >= 30:
        emoji = "🟢"
        conf = "HIGH"
    elif score >= 15:
        emoji = "🟡"
        conf = "MEDIUM"
    else:
        emoji = "🔴"
        conf = "LOW"
    
    info = f"**Candidate #{index}**\n"
    info += f"{emoji} Confidence: **{conf}** ({score:.1f})\n"
    info += f"📋 Method: `{method}`\n"
    
    if depth > 0:
        info += f"🔄 Layers: {depth}\n"
    
    if candidate.get('note'):
        info += f"💬 {candidate['note']}\n"
    
    return info

# ============================================================================
# BOT COMMANDS
# ============================================================================
@bot.event
async def on_ready():
    logger.info(f"✅ Bot ready: {bot.user}")
    audit_log("bot_start", 0, "system", {"mode": SCAN_MODE})

@bot.command(name="help")
async def help_cmd(ctx):
    """Help command"""
    embed = discord.Embed(
        title="🤖 Ultimate Lua Scanner Bot",
        description="Advanced multi-layer deobfuscator with security features",
        color=discord.Color.purple()
    )
    
    embed.add_field(
        name="📤 Usage",
        value="Upload `.lua` file → Bot scans automatically",
        inline=False
    )
    
    embed.add_field(
        name="🌟 Features",
        value=(
            "✅ Multi-layer recursive deobfuscation (5 layers)\n"
            "✅ Smart XOR bruteforce (256 keys)\n"
            "✅ Code beautifier & variable hints\n"
            "✅ Security validation & risk assessment\n"
            "✅ Rate limiting & audit logging"
        ),
        inline=False
    )
    
    embed.add_field(
        name="⚙️ Commands",
        value="`!help` `!status` `!stats`",
        inline=False
    )
    
    await ctx.send(embed=embed)

@bot.command(name="status")
async def status_cmd(ctx):
    """Show status"""
    user_id = str(ctx.author.id)
    now = datetime.utcnow()
    
    hour_ago = now - timedelta(hours=1)
    day_ago = now - timedelta(days=1)
    
    hourly = len([ts for ts in rate_limiter.hourly[user_id] if ts > hour_ago])
    daily = len([ts for ts in rate_limiter.daily[user_id] if ts > day_ago])
    
    embed = discord.Embed(title="📊 Your Status", color=discord.Color.blue())
    embed.add_field(name="Mode", value=SCAN_MODE, inline=True)
    embed.add_field(name="Usage (1h)", value=f"{hourly}/{MAX_FILES_PER_USER_HOUR}", inline=True)
    embed.add_field(name="Usage (24h)", value=f"{daily}/{MAX_FILES_PER_USER_DAY}", inline=True)
    
    await ctx.send(embed=embed)

# ============================================================================
# FILE SCANNING
# ============================================================================
@bot.event
async def on_message(message):
    if message.author == bot.user:
        return
    
    await bot.process_commands(message)
    
    if ALLOWED_CHANNEL and str(message.channel.id) != str(ALLOWED_CHANNEL):
        return
    
    if message.attachments:
        for att in message.attachments:
            if not att.filename.lower().endswith(".lua"):
                continue
            
            # ========== SECURITY CHECKS ==========
            
            # 1. Rate limit
            allowed, reason = rate_limiter.check_limit(message.author.id)
            if not allowed:
                await message.channel.send(f"❌ {reason}")
                audit_log("rate_limit", message.author.id, str(message.author), {"file": att.filename})
                continue
            
            # 2. File size
            if att.size > MAX_FILE_SIZE:
                await message.channel.send(f"❌ File too large: {att.size/1e6:.1f}MB (max {MAX_FILE_SIZE/1e6:.1f}MB)")
                audit_log("file_too_large", message.author.id, str(message.author), {"file": att.filename, "size": att.size})
                continue
            
            # Record attempt
            rate_limiter.record(message.author.id)
            
            # ========== START SCAN ==========
            
            scan_msg = await message.channel.send(
                f"🔍 **Scanning:** `{att.filename}`\n"
                f"⚡ Multi-layer deobfuscation active...\n"
                f"🔒 Security validation enabled"
            )
            
            # Read file
            try:
                data = await att.read()
                content = data.decode("utf-8", errors="ignore")
            except:
                await scan_msg.edit(content="❌ Failed to read file")
                continue
            
            # Calculate hash
            file_hash = calculate_hash(content)
            
            # Security validation
            is_safe, risk_level, warnings = validate_file_security(content, att.filename)
            
            audit_log("scan_start", message.author.id, str(message.author), {
                "file": att.filename,
                "size": att.size,
                "hash": file_hash,
                "risk": risk_level
            })
            
            # Show warnings
            if warnings:
                risk_emoji = {"low": "🟢", "medium": "🟡", "high": "🔴"}
                warn_msg = f"{risk_emoji.get(risk_level, '⚠️')} **Risk: {risk_level.upper()}**\n"
                warn_msg += "\n".join(warnings[:5])
                await message.channel.send(warn_msg)
            
            # Perform scan with timeout
            try:
                result = await safe_scan_timeout(engine, content, att.filename)
            except Exception as e:
                logger.exception("Scan error")
                await scan_msg.edit(content=f"❌ Error: {e}")
                audit_log("scan_error", message.author.id, str(message.author), {"file": att.filename, "error": str(e)})
                continue
            
            if not result or not result[0]:
                await scan_msg.edit(content="⚠️ Scan timeout or no results")
                continue
            
            summary, deobs, report_path = result
            
            await scan_msg.edit(content="✅ **Scan complete!**")
            
            # ========== SEND RESULTS ==========
            
            # Results embed
            if deobs:
                detections = engine.detect_all(content)
                embed = create_embed(att.filename, detections, len(deobs), risk_level)
                await message.channel.send(embed=embed)
            
            # Text summary
            if summary:
                if len(summary) > 1900:
                    await message.channel.send(
                        "📄 **Summary:**",
                        file=discord.File(io.StringIO(summary), filename=f"{att.filename}_summary.txt")
                    )
                else:
                    await message.channel.send(f"```\n{summary[:1900]}\n```")
            
            # Deobfuscation results
            if not deobs:
                await message.channel.send("ℹ️ No deobfuscation candidates found")
            else:
                await message.channel.send(f"🎯 **Top {min(len(deobs), MAX_DEOB_SEND)} Results:**")
                
                sent = 0
                for idx, cand in enumerate(deobs, 1):
                    if sent >= MAX_DEOB_SEND:
                        remaining = len(deobs) - sent
                        if remaining > 0:
                            await message.channel.send(f"ℹ️ +{remaining} more in full report")
                        break
                    
                    # Candidate info
                    info = format_candidate(cand, idx)
                    await message.channel.send(info)
                    
                    # Get content
                    content_send = cand.get('decoded_full_beautified') or cand.get('decoded_full') or cand.get('decoded_preview')
                    
                    if not content_send:
                        continue
                    
                    if not isinstance(content_send, str):
                        content_send = json.dumps(content_send, ensure_ascii=False, indent=2)
                    
                    # Size check
                    content_bytes = content_send.encode("utf-8", errors="replace")
                    if len(content_bytes) > MAX_DEOB_BYTES:
                        truncated = content_send[:MAX_DEOB_BYTES] + "\n\n--[[ TRUNCATED ]]--"
                        fp = io.StringIO(truncated)
                        fname = f"{att.filename}_deob{idx}_truncated.txt"
                    else:
                        fp = io.StringIO(content_send)
                        method = cand.get('method', 'deob').replace(' ', '_').replace('/', '_')
                        suffix = "_beautified" if cand.get('decoded_full_beautified') else ""
                        fname = f"{att.filename}_deob{idx}_{method}{suffix}.lua"
                    
                    # Send file
                    try:
                        await message.channel.send("📥 **Download:**", file=discord.File(fp=fp, filename=fname))
                        sent += 1
                        
                        # Variable suggestions
                        if cand.get('variable_suggestions'):
                            suggs = cand['variable_suggestions']
                            if len(suggs) > 0:
                                sugg_txt = "💡 **Variable Hints:**\n```\n"
                                for old, new in list(suggs.items())[:10]:
                                    sugg_txt += f"{old:12s} → {new}\n"
                                sugg_txt += "```"
                                await message.channel.send(sugg_txt)
                    except Exception as e:
                        logger.exception("Send file failed")
                        try:
                            preview = content_send[:1500]
                            await message.channel.send(f"⚠️ Preview:\n```lua\n{preview}\n```")
                            sent += 1
                        except:
                            pass
            
            # Full report
            if report_path and os.path.exists(report_path):
                try:
                    await message.channel.send("📊 **Full Report:**", file=discord.File(report_path))
                except:
                    logger.exception("Report send failed")
            
            # Audit log completion
            audit_log("scan_complete", message.author.id, str(message.author), {
                "file": att.filename,
                "hash": file_hash,
                "candidates": len(deobs) if deobs else 0,
                "risk": risk_level
            })
            
            logger.info(f"✅ Scan complete: {att.filename} | User: {message.author} | Candidates: {len(deobs) if deobs else 0}")

# ============================================================================
# RUN
# ============================================================================
if __name__ == "__main__":
    logger.info("=" * 60)
    logger.info("🚀 ULTIMATE LUA SCANNER BOT STARTING")
    logger.info("=" * 60)
    logger.info(f"⚡ Engine: ScannerEngineV3 (Multi-layer + Beautifier)")
    logger.info(f"🔒 Security: Enabled (Rate limit + Validation)")
    logger.info(f"⚙️ Mode: {SCAN_MODE}")
    logger.info(f"📊 Max layers: {'5' if SCAN_MODE == 'deep' else '3'}")
    logger.info(f"🔐 XOR keys: {'256' if SCAN_MODE == 'deep' else '128'}")
    logger.info("=" * 60)
    
    try:
        bot.run(TOKEN)
    except Exception as e:
        logger.error(f"Bot failed: {e}")
        raise