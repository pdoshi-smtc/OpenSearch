from flask import Blueprint, render_template, jsonify, request
from datetime import datetime, timezone, timedelta
import json
import os
import threading
from dotenv import load_dotenv

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_refresh_lock = threading.Lock()

# Load environment variables
load_dotenv()

# Create blueprint
alerts_bp = Blueprint('alerts', __name__, 
                     template_folder='templates',
                     static_folder='static')

class AlertsManager:
    def __init__(self, alerts_file='data/alerts.json'):
        self.alerts_file = alerts_file
        self.alerts_data = self.load_alerts()
    
    def load_alerts(self):
        """Load alerts from JSON file"""
        try:
            if os.path.exists(self.alerts_file):
                with open(self.alerts_file, 'r', encoding='utf-8') as f:
                    return json.load(f)
            else:
                print(f"Warning: {self.alerts_file} not found")
                return {'alerts': [], 'metadata': {}}
        except Exception as e:
            print(f"Error loading alerts: {e}")
            return {'alerts': [], 'metadata': {}}
    
    def reload_alerts(self):
        """Reload alerts from file"""
        self.alerts_data = self.load_alerts()
    
    def get_filtered_alerts(self, start_date, end_date, extra_alerts=None):
        """Get alerts filtered by date range, from the saved alerts plus extra_alerts
        (alerts fetched live from JSM for dates outside the saved window)."""
        try:
            # Parse dates as UTC
            start_dt = datetime.fromisoformat(start_date).replace(tzinfo=timezone.utc)
            end_dt = datetime.fromisoformat(end_date).replace(tzinfo=timezone.utc)

            # Convert to milliseconds
            start_timestamp = int(start_dt.timestamp() * 1000)
            end_timestamp = int(end_dt.timestamp() * 1000)

            # Filter alerts
            filtered_alerts = []
            current_time = datetime.now(timezone.utc)

            pool = {a.get('id') or a.get('tinyId'): a for a in (extra_alerts or [])}
            pool.update({a.get('id') or a.get('tinyId'): a for a in self.alerts_data.get('alerts', [])})

            for alert in pool.values():
                created_at = alert.get('createdAt', 0)
                if start_timestamp <= created_at <= end_timestamp:
                    # Calculate duration since creation
                    created_dt = datetime.fromtimestamp(created_at / 1000, tz=timezone.utc)
                    duration = current_time - created_dt
                    
                    # Format duration
                    total_seconds = int(duration.total_seconds())
                    days = total_seconds // 86400
                    hours = (total_seconds % 86400) // 3600
                    minutes = (total_seconds % 3600) // 60
                    
                    if days > 0:
                        alert['duration_formatted'] = f"{days}d {hours}h {minutes}m"
                    else:
                        alert['duration_formatted'] = f"{hours}h {minutes}m"
                    
                    # Format acknowledged by
                    owner = alert.get('owner', '')
                    if owner:
                        alert['acknowledged_by'] = owner
                    else:
                        alert['acknowledged_by'] = "Not acknowledged"
                    
                    # Add formatted dates
                    alert['created_date_formatted'] = created_dt.strftime('%Y-%m-%d %H:%M:%S UTC')
                    
                    # Calculate age in days
                    alert['age_days'] = (current_time - created_dt).days
                    
                    filtered_alerts.append(alert)
            
            # Sort by createdAt descending
            filtered_alerts.sort(key=lambda x: x.get('createdAt', 0), reverse=True)
            
            # Calculate statistics
            return self.calculate_statistics(filtered_alerts, start_dt, end_dt)
            
        except Exception as e:
            raise ValueError(f"Error filtering alerts: {str(e)}")
    
    def calculate_statistics(self, alerts, start_dt, end_dt):
        """Calculate statistics for filtered alerts"""
        priority_stats = {'P1': 0, 'P2': 0, 'P3': 0, 'P4': 0, 'P5': 0}
        status_stats = {'open': 0, 'closed': 0}
        source_stats = {}
        acknowledged_stats = {'acknowledged': 0, 'not_acknowledged': 0}
        
        for alert in alerts:
            # Priority stats
            priority = alert.get('priority', 'Unknown')
            if priority in priority_stats:
                priority_stats[priority] += 1
            
            # Status stats
            status = alert.get('status', 'unknown').lower()
            if status in status_stats:
                status_stats[status] += 1
            
            # Source stats
            source = alert.get('source', 'Unknown')
            source_stats[source] = source_stats.get(source, 0) + 1
            
            # Acknowledged stats
            if alert.get('acknowledged', False):
                acknowledged_stats['acknowledged'] += 1
            else:
                acknowledged_stats['not_acknowledged'] += 1
        
        # Sort source stats by count
        top_sources = sorted(source_stats.items(), key=lambda x: x[1], reverse=True)[:5]
        
        return {
            'alerts': alerts,
            'stats': {
                'total': len(alerts),
                'totalInFile': len(self.alerts_data.get('alerts', [])),
                'priorities': priority_stats,
                'statuses': status_stats,
                'sources': dict(top_sources),
                'acknowledged': acknowledged_stats
            },
            'dateRange': {
                'start': start_dt.strftime('%Y-%m-%d %H:%M UTC'),
                'end': end_dt.strftime('%Y-%m-%d %H:%M UTC')
            }
        }
    
    def get_alert_trends(self, days=7):
        """Get alert trends for the last N days"""
        current_time = datetime.now(timezone.utc)
        trends = []
        
        for i in range(days):
            date = current_time - timedelta(days=i)
            date_start = date.replace(hour=0, minute=0, second=0, microsecond=0)
            date_end = date.replace(hour=23, minute=59, second=59, microsecond=999999)
            
            # Count alerts for this day
            count = 0
            for alert in self.alerts_data.get('alerts', []):
                created_at = alert.get('createdAt', 0)
                if date_start.timestamp() * 1000 <= created_at <= date_end.timestamp() * 1000:
                    count += 1
            
            trends.append({
                'date': date.strftime('%Y-%m-%d'),
                'count': count
            })
        
        trends.reverse()  # Show oldest to newest
        return trends

# Initialize alerts manager
alerts_manager = None

def initialize_alerts_manager():
    """Initialize the alerts manager on startup"""
    global alerts_manager
    try:
        print("Initializing Alerts Manager...")
        alerts_file = os.path.join(ROOT, 'data', 'alerts.json')
        alerts_manager = AlertsManager(alerts_file)
        print("✅ Alerts Manager initialized successfully")
    except Exception as e:
        print(f"❌ Error initializing Alerts Manager: {e}")
        raise

# Initialize when blueprint is registered
initialize_alerts_manager()

@alerts_bp.route('/')
def alerts_home():
    """Main alerts page"""
    return render_template('alerts.html')

AUTO_REFRESH_AFTER_SECONDS = 120   # search re-fetches new alerts when the saved ones are older than this
_range_cache = {}                   # (start_ms, end_ms) -> (fetched_at, alerts, truncated)
_RANGE_CACHE_TTL = 600
_RANGE_CACHE_MAX = 8


def _ms(dt):
    return int(dt.timestamp() * 1000)


def _fetch_older(extractor, start_ms, end_ms):
    """Alerts in [start_ms, end_ms] fetched live from JSM, cached for a few minutes."""
    key = (start_ms // 60000, end_ms // 60000)
    hit = _range_cache.get(key)
    now = datetime.now(timezone.utc).timestamp()
    if hit and now - hit[0] < _RANGE_CACHE_TTL:
        return hit[1], hit[2]
    alerts, truncated = extractor.fetch_range(start_ms, end_ms)
    if len(_range_cache) >= _RANGE_CACHE_MAX:
        _range_cache.pop(min(_range_cache, key=lambda k: _range_cache[k][0]))
    _range_cache[key] = (now, alerts, truncated)
    return alerts, truncated


@alerts_bp.route('/api/alerts')
def get_alerts():
    """Alerts in a date range. The last ALERTS_DAYS_BACK days are kept in data/alerts.json:
    - if the range reaches past the last refresh, new alerts are fetched first (incremental);
    - the part of the range older than the saved window is fetched live from JSM (not saved)."""
    try:
        # Get query parameters
        start_date = request.args.get('start')
        end_date = request.args.get('end')

        if not start_date or not end_date:
            return jsonify({'error': 'Start and end dates are required'}), 400

        try:
            start_dt = datetime.fromisoformat(start_date).replace(tzinfo=timezone.utc)
            end_dt = datetime.fromisoformat(end_date).replace(tzinfo=timezone.utc)
        except ValueError:
            return jsonify({'error': 'Dates must be ISO format, e.g. 2026-12-01T00:00:00'}), 400
        if end_dt < start_dt:
            return jsonify({'error': 'The end date is before the start date'}), 400

        from scripts.extract_alerts_data import AlertsDataExtractor
        notes, warnings = [], []
        now = datetime.now(timezone.utc)
        try:
            extractor = AlertsDataExtractor()
        except ValueError as e:
            extractor = None
            warnings.append(f"JSM is not configured ({e}); showing saved alerts only.")

        # 1. Range reaches past the last refresh -> fetch the new alerts first
        state = extractor.load_state() if extractor else {}
        last_fetched = state.get('last_fetched_at') or alerts_manager.alerts_data.get('metadata', {}).get('fetched_at')
        last_fetched_dt = datetime.fromisoformat(last_fetched) if last_fetched else None
        if extractor and (last_fetched_dt is None or end_dt > last_fetched_dt) and \
                (last_fetched_dt is None or (now - last_fetched_dt).total_seconds() > AUTO_REFRESH_AFTER_SECONDS):
            if _refresh_lock.acquire(blocking=False):
                try:
                    r = extractor.refresh()
                    if r['new']:
                        notes.append(f"Fetched {r['new']} new alerts from JSM before searching.")
                    last_fetched_dt = now
                except Exception as e:
                    warnings.append(f"Could not fetch new alerts from JSM ({e}); results may miss the latest alerts.")
                finally:
                    _refresh_lock.release()

        alerts_manager.reload_alerts()

        # 2. Range starts before the saved window -> fetch that part live from JSM
        days_back = extractor.days_back if extractor else int(os.getenv('ALERTS_DAYS_BACK', 30))
        saved_from = (last_fetched_dt or now) - timedelta(days=days_back)
        extra = []
        if start_dt < saved_from:
            older_end = min(end_dt, saved_from)
            if extractor:
                try:
                    extra, truncated = _fetch_older(extractor, _ms(start_dt), _ms(older_end))
                    notes.append(f"Saved alerts cover the last {days_back} days (from "
                                 f"{saved_from:%Y-%m-%d %H:%M} UTC); {len(extra):,} older alerts were fetched "
                                 f"live from JSM.")
                    if truncated:
                        warnings.append(f"Only the newest {len(extra):,} alerts before {saved_from:%Y-%m-%d} were "
                                        f"fetched (limit ALERTS_ON_DEMAND_MAX); narrow the date range to see all.")
                except Exception as e:
                    warnings.append(f"Alerts before {saved_from:%Y-%m-%d %H:%M} UTC are not saved and could not be "
                                    f"fetched from JSM ({e}); only the saved part is shown.")
            else:
                warnings.append(f"Alerts before {saved_from:%Y-%m-%d %H:%M} UTC are not saved; only the saved part is shown.")

        result = alerts_manager.get_filtered_alerts(start_date, end_date, extra)
        result['notes'] = notes
        result['warnings'] = warnings
        result['coverage'] = {
            'saved_from': f"{saved_from:%Y-%m-%d %H:%M} UTC",
            'last_fetched': f"{last_fetched_dt:%Y-%m-%d %H:%M} UTC" if last_fetched_dt else None,
            'from_jsm_live': len(extra),
        }
        return jsonify(result)
        
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    except Exception as e:
        return jsonify({'error': f'Server error: {str(e)}'}), 500

@alerts_bp.route('/api/alerts/stats')
def get_alert_stats():
    """Get overall alert statistics"""
    try:
        alerts_manager.reload_alerts()
        
        all_alerts = alerts_manager.alerts_data.get('alerts', [])
        
        # Basic stats
        total_alerts = len(all_alerts)
        
        # Priority distribution
        priority_counts = {}
        status_counts = {}
        
        for alert in all_alerts:
            priority = alert.get('priority', 'Unknown')
            priority_counts[priority] = priority_counts.get(priority, 0) + 1
            
            status = alert.get('status', 'unknown')
            status_counts[status] = status_counts.get(status, 0) + 1
        
        return jsonify({
            'total_alerts': total_alerts,
            'priority_distribution': priority_counts,
            'status_distribution': status_counts,
            'last_updated': alerts_manager.alerts_data.get('metadata', {}).get('fetched_at', 'Unknown')
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@alerts_bp.route('/api/alerts/trends')
def get_alert_trends():
    """Get alert trends for the last 7 days"""
    try:
        days = int(request.args.get('days', 7))
        trends = alerts_manager.get_alert_trends(days)
        return jsonify({'trends': trends})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@alerts_bp.route('/api/alerts/refresh')
def refresh_alerts():
    """Fetch new alerts from the JSM alerts API into data/alerts.json, then reload.
    The first run fetches the last ALERTS_DAYS_BACK days (default 30); later runs only new ones."""
    if not _refresh_lock.acquire(blocking=False):
        return jsonify({'success': False, 'error': 'A refresh is already running, try again shortly'}), 409
    try:
        from scripts.extract_alerts_data import AlertsDataExtractor
        result = AlertsDataExtractor().refresh()
        alerts_manager.reload_alerts()
        return jsonify({
            'success': True,
            'message': (f"{result['new']} new alerts fetched since {result['since']} "
                        f"({result['fetched'] - result['new']} recent ones re-checked for status changes). "
                        if result.get('incremental') else
                        f"First load: fetched the last {result['window_days']} days of alerts. ")
                       + f"Dashboard now holds {result['total']:,} alerts (last {result['window_days']} days).",
            'new': result.get('new'),
            'total_alerts': result['total'],
            'fetched': result['fetched'],
            'last_updated': alerts_manager.alerts_data.get('metadata', {}).get('fetched_at'),
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500
    finally:
        _refresh_lock.release()