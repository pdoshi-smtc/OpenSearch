#!/usr/bin/env python3
"""
Daily script to extract JIRA data for Similarity Search application
This script should be scheduled to run daily using cron or task scheduler
"""

import os
import re
import sys
import time
from datetime import datetime
import requests
from requests.auth import HTTPBasicAuth
import json
import logging
from dotenv import load_dotenv

# Repo root, so the script works from any working directory
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(ROOT)

# Load environment variables
load_dotenv(os.path.join(ROOT, '.env'))

# Configure logging (the folder must exist before the FileHandler opens it)
os.makedirs(os.path.join(ROOT, 'logs'), exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(os.path.join(ROOT, 'logs', 'jira_extraction.log'), encoding='utf-8'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class JiraDataExtractor:
    def __init__(self):
        self.jira_url = (os.getenv('JIRA_BASE_URL') or '').rstrip('/')
        self.api_token = os.getenv('JIRA_API_TOKEN')
        self.user_email = os.getenv('JIRA_USER_EMAIL')
        self.output_file = os.path.join(ROOT, 'data', 'raw', 'jira_tickets.json')

        if not self.api_token or not self.user_email:
            logger.error("JIRA credentials not found in environment variables")
            raise ValueError("Please set JIRA_API_TOKEN and JIRA_USER_EMAIL in .env file")
        self.session = requests.Session()
        self.session.auth = HTTPBasicAuth(self.user_email, self.api_token)
        self.session.headers.update({"Accept": "application/json"})

    def _get(self, url, params=None, retries=5):
        """GET with a timeout, retrying on 429 / 5xx (Jira Cloud rate limits)."""
        for attempt in range(retries):
            response = self.session.get(url, params=params, timeout=60)
            if response.status_code != 429 and response.status_code < 500:
                break
            try:
                wait = int(response.headers.get('Retry-After', ''))
            except ValueError:
                wait = 2 ** attempt
            logger.warning(f"HTTP {response.status_code} from Jira; retry {attempt + 1}/{retries} in {wait}s")
            time.sleep(wait)
        response.raise_for_status()
        return response.json()

    def fetch_all_comments(self, key):
        """Every comment of one issue, oldest first. The search API only returns the first page,
        and for resolved tickets the last comment is usually how the incident was fixed."""
        comments, start = [], 0
        while True:
            data = self._get(f"{self.jira_url}/rest/api/3/issue/{key}/comment",
                             {'startAt': start, 'maxResults': 100, 'orderBy': 'created'})
            page = data.get('comments', [])
            comments.extend(page)
            start += len(page)
            if not page or start >= data.get('total', 0):
                return comments

    def get_jira_issues(self, jql_query, max_tickets=500):
        """Fetch issues from JIRA using JQL with proper pagination"""
        all_issues = []
        fetched_ids = set()  # Track unique issue IDs to avoid duplicates
        next_page_token = None
        batch_size = 100  # JIRA API allows up to 100 per request
        page_count = 0
        
        while len(all_issues) < max_tickets:
            # Calculate how many to fetch in this batch
            remaining = max_tickets - len(all_issues)
            current_batch_size = min(batch_size, remaining)
            
            url = f"{self.jira_url}/rest/api/3/search/jql"
            
            # Build params - use nextPageToken if available
            params = {
                'jql': jql_query,
                'maxResults': current_batch_size,
                'fields': 'summary,description,status,priority,created,assignee,reporter,issuetype,updated,labels,components,comment',
                'expand': 'renderedFields'
            }
            
            # Use nextPageToken for pagination if available, otherwise use startAt
            if next_page_token:
                params['nextPageToken'] = next_page_token
                logger.info(f"Requesting batch with nextPageToken, maxResults={current_batch_size}")
            else:
                params['startAt'] = len(all_issues)
                logger.info(f"Requesting batch: startAt={params['startAt']}, maxResults={current_batch_size}")
            
            try:
                data = self._get(url, params)

                # Debug: Log what we got from API
                total_in_response = data.get('total', 'not provided')
                issues = data.get('issues', [])
                logger.info(f"API Response: total={total_in_response}, issues_in_batch={len(issues)}, page={page_count + 1}")
                
                # Check for nextPageToken in response
                next_page_token = data.get('nextPageToken')
                
                # If no issues returned, we've reached the end
                if not issues or len(issues) == 0:
                    logger.info("No more issues to fetch - empty batch returned")
                    break
                
                # Add only unique issues
                new_issues_count = 0
                for issue in issues:
                    issue_id = issue.get('id')
                    if issue_id and issue_id not in fetched_ids:
                        all_issues.append(issue)
                        fetched_ids.add(issue_id)
                        new_issues_count += 1
                
                logger.info(f"Added {new_issues_count} new unique issues. Total unique issues: {len(all_issues)}")
                
                # If no new unique issues were added, we might be in a loop
                if new_issues_count == 0:
                    logger.warning("No new unique issues in this batch - may have reached the end of unique results")
                    break
                
                # Check if we've reached the maximum we want to fetch
                if len(all_issues) >= max_tickets:
                    logger.info(f"Reached max_tickets limit of {max_tickets}")
                    all_issues = all_issues[:max_tickets]  # Trim to exact max_tickets
                    break
                
                # Check if this is the last page
                is_last = data.get('isLast', False)
                if is_last:
                    logger.info("Reached last page according to API")
                    break
                
                # If we got fewer issues than requested and no nextPageToken, we've reached the end
                if len(issues) < current_batch_size and not next_page_token:
                    logger.info(f"Fetched all available issues (got {len(issues)} in last batch, requested {current_batch_size})")
                    break
                
                page_count += 1
                
            except requests.exceptions.RequestException as e:
                logger.error(f"Error fetching JIRA issues: {e}")
                body = e.response.text[:500] if getattr(e, 'response', None) is not None else 'No response'
                logger.error(f"Response content: {body}")
                break
        
        logger.info(f"Total unique issues fetched: {len(all_issues)}")
        return all_issues
    
    def process_issues(self, issues):
        """Process JIRA issues into the required format"""
        processed_data = []
        
        for issue in issues:
            fields = issue.get('fields', {})
            
            # Generate document ID
            doc_id = f"jira_{issue.get('id', '')}"
            
            # Extract summary and description
            summary = fields.get('summary', '')
            
            # Handle description - it might be in ADF format or plain text
            description = self.clean_description(fields.get('description', ''))
            
            # Create searchable text
            searchable_text = f"{summary} {description}".strip()
            
            # Extract comments (fetch the full thread when the search API truncated it)
            comments = []
            comment_data = fields.get('comment') or {}
            raw_comments = comment_data.get('comments', [])
            if comment_data.get('total', 0) > len(raw_comments):
                try:
                    raw_comments = self.fetch_all_comments(issue.get('key'))
                except requests.exceptions.RequestException as e:
                    logger.warning(f"Could not fetch all comments for {issue.get('key')}: {e}")
            if raw_comments:
                for comment in raw_comments:
                    comment_body = comment.get('body', '')
                    # Handle ADF format in comments
                    if isinstance(comment_body, dict):
                        comment_text = self.extract_text_from_adf(comment_body)
                    else:
                        comment_text = str(comment_body)
                    
                    comments.append({
                        'author': comment.get('author', {}).get('displayName', 'Unknown'),
                        'created': comment.get('created', ''),
                        'updated': comment.get('updated', ''),
                        'body': comment_text
                    })
            
            # Build the issue data in the exact format requested
            issue_data = {
                'id': doc_id,
                'key': issue.get('key', ''),
                'issue_id': issue.get('id', ''),
                'type': fields.get('issuetype', {}).get('name', 'Unknown') if fields.get('issuetype') else 'Unknown',
                'summary': summary,
                'description': description,
                'searchable_text': searchable_text,
                'assignee': fields.get('assignee', {}).get('displayName', 'Unassigned') if fields.get('assignee') else 'Unassigned',
                'reporter': fields.get('reporter', {}).get('displayName', '') if fields.get('reporter') else '',
                'priority': fields.get('priority', {}).get('name', 'Unknown') if fields.get('priority') else 'Unknown',
                'status': fields.get('status', {}).get('name', 'Unknown') if fields.get('status') else 'Unknown',
                'created': fields.get('created', ''),
                'updated': fields.get('updated', ''),
                'labels': fields.get('labels', []),
                'components': [c.get('name', '') for c in fields.get('components', [])] if fields.get('components') else [],
                'comments': comments,
                'metadata': {
                    'url': f"{self.jira_url}/browse/{issue.get('key', '')}",
                    'last_indexed': datetime.now().isoformat()
                }
            }
            
            processed_data.append(issue_data)
        
        return processed_data
    
    def extract_text_from_adf(self, adf_content):
        """Extract plain text from ADF content"""
        if not isinstance(adf_content, dict):
            return str(adf_content)
        
        text_parts = []
        
        def extract_from_node(node):
            if isinstance(node, dict):
                # Extract text from text nodes
                if node.get('type') == 'text':
                    text_parts.append(node.get('text', ''))
                # Recursively process content
                if 'content' in node:
                    for item in node.get('content', []):
                        extract_from_node(item)
            elif isinstance(node, list):
                for item in node:
                    extract_from_node(item)
        
        # Start extraction from the root content
        if 'content' in adf_content:
            extract_from_node(adf_content.get('content', []))
        else:
            extract_from_node(adf_content)
        
        return ' '.join(text_parts)

    
    def clean_description(self, description):
        """Clean JIRA description text"""
        # Handle None or empty description
        if not description:
            return ''

        # If description is a dict (Atlassian Document Format), extract plain text
        if isinstance(description, dict):
            text_parts = []

            def extract_text(node):
                if isinstance(node, dict):
                    # Extract text from text nodes
                    if node.get('type') == 'text':
                        text_parts.append(node.get('text', ''))
                    # Recursively process content
                    if 'content' in node:
                        for item in node.get('content', []):
                            extract_text(item)
                elif isinstance(node, list):
                    for item in node:
                        extract_text(item)

            # Start extraction from the root content
            if 'content' in description:
                extract_text(description.get('content', []))
            else:
                extract_text(description)
                
            description = ' '.join(text_parts)

        # Now ensure it's a string
        if not isinstance(description, str):
            description = str(description)

        # Remove {code} blocks
        description = re.sub(r'\{code.*?\}.*?\{code\}', '', description, flags=re.DOTALL)

        # Remove other JIRA markup. Single '-' and '_' are kept: they are part of hostnames,
        # circuit IDs and error codes (r004-dal01-ngn, SMS_MO_FAIL) that keyword search must match.
        description = re.sub(r'\{.*?\}', '', description)
        description = re.sub(r'\[([^|\]]*)\|[^\]]*\]', r'\1', description)  # [text|link] -> text
        description = re.sub(r'(?<!\w)h[1-6]\.\s', ' ', description)        # h1. headings
        description = re.sub(r'\*+', '', description)
        description = re.sub(r'-{2,}', ' ', description)                     # ---- rules
        description = re.sub(r'_{2,}', ' ', description)

        # Clean whitespace
        description = ' '.join(description.split())

        return description[:2000]  # Limit description length
    
    def extract_and_save(self):
        """Main extraction process"""
        logger.info("Starting JIRA data extraction...")
        
        # Global NOC incidents (excluding P5-Lowest) since 2025-11-01, newest first.
        # Override the whole query with JIRA_JQL in .env.
        max_tickets = int(os.getenv('JIRA_MAX_TICKETS', '20000'))
        default_jql = ('project = "Global NOC" AND type = Incident AND priority != "P5-Lowest" '
                       'AND created >= "2025/11/01" ORDER BY created DESC')

        jql_queries = [
            os.getenv('JIRA_JQL') or default_jql
            # Add more queries as needed
        ]
        
        all_issues = []
        for jql in jql_queries:
            logger.info(f"Executing JQL: {jql}")
            logger.info(f"Max tickets to fetch: {max_tickets}")
            issues = self.get_jira_issues(jql, max_tickets=max_tickets)
            all_issues.extend(issues)
            logger.info(f"Fetched {len(issues)} issues for this query")
        
        if not all_issues:
            logger.warning("No issues found")
            return
        
        # Process issues
        logger.info(f"Processing {len(all_issues)} issues...")
        processed_issues = self.process_issues(all_issues)
        
        # Remove duplicates based on issue_id
        unique_issues = []
        seen_ids = set()
        for issue in processed_issues:
            if issue['issue_id'] not in seen_ids:
                unique_issues.append(issue)
                seen_ids.add(issue['issue_id'])
        
        if len(processed_issues) != len(unique_issues):
            logger.info(f"Removed {len(processed_issues) - len(unique_issues)} duplicate issues")
        
        # Save to JSON
        # Write to a temp file and swap it in, so a reader (or a file lock / sync tool) never sees
        # a half-written or stale-tail file.
        os.makedirs(os.path.dirname(self.output_file), exist_ok=True)
        tmp_file = self.output_file + '.tmp'
        with open(tmp_file, 'w', encoding='utf-8') as f:
            json.dump(unique_issues, f, indent=2, ensure_ascii=False)
        os.replace(tmp_file, self.output_file)
        logger.info(f"Saved {len(unique_issues)} issues to {self.output_file}")
        
        # Create status and priority distributions for metadata
        status_dist = {}
        priority_dist = {}
        for issue in unique_issues:
            status = issue.get('status', 'Unknown')
            priority = issue.get('priority', 'Unknown')
            status_dist[status] = status_dist.get(status, 0) + 1
            priority_dist[priority] = priority_dist.get(priority, 0) + 1
        
        # Save metadata
        metadata = {
            'extraction_date': datetime.now().isoformat(),
            'total_issues': len(unique_issues),
            'status_distribution': status_dist,
            'priority_distribution': priority_dist
        }
        
        with open(os.path.join(ROOT, 'data', 'raw', 'jira_metadata.json'), 'w') as f:
            json.dump(metadata, f, indent=2)
        
        logger.info("Extraction completed successfully")
        
        return unique_issues

def main():
    """Main function"""
    try:
        # Run extraction
        extractor = JiraDataExtractor()
        issues = extractor.extract_and_save()
        
        # Print summary
        if issues:
            print(f"\nExtraction Summary:")
            print(f"Total issues: {len(issues)}")
            
            # Get date range
            dates = [issue['created'] for issue in issues if issue.get('created')]
            if dates:
                print(f"Date range: {min(dates)} to {max(dates)}")
            
            # Status distribution
            status_counts = {}
            for issue in issues:
                status = issue.get('status', 'Unknown')
                status_counts[status] = status_counts.get(status, 0) + 1
            
            print(f"\nStatus distribution:")
            for status, count in sorted(status_counts.items(), key=lambda x: x[1], reverse=True):
                print(f"  {status}: {count}")
            
    except Exception as e:
        logger.error(f"Extraction failed: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()