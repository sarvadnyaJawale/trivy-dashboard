"""
Trivy Vulnerability Result Parser

Parses Trivy SchemaVersion 2 native JSON output into normalized
per-CVE finding dicts suitable for the Finding model.

Trivy JSON structure:
{
    "SchemaVersion": 2,
    "ArtifactName": "image:tag",
    "Results": [
        {
            "Target": "alpine:3.18 (alpine 3.18.4)",
            "Class": "os-pkgs" | "lang-pkgs",
            "Type": "alpine" | "debian" | "gobinary" | "jar" | ...,
            "Vulnerabilities": [ { VulnerabilityID, PkgName, ... } ]
        }
    ]
}
"""

import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


def _strip_image_tag(image: str) -> str:
    """Strip tag/digest from container image reference for stable fingerprinting.

    registry.example.com/myapp:v1.2.3  → registry.example.com/myapp
    registry:5000/app:latest           → registry:5000/app
    registry:5000/app                  → registry:5000/app  (no tag)
    image@sha256:abc                   → image  (digest)
    """
    at_pos = image.find('@')
    if at_pos != -1:
        image = image[:at_pos]
    last_colon = image.rfind(':')
    if last_colon == -1:
        return image
    if '/' in image[last_colon:]:
        return image
    return image[:last_colon]


_SEV_MAP = {
    'CRITICAL': 'Critical',
    'HIGH': 'High',
    'MEDIUM': 'Medium',
    'LOW': 'Low',
    'UNKNOWN': 'Info',
}


class TrivyResultParser:
    """Parse Trivy JSON vulnerability reports into normalized findings."""

    def parse_trivy_json(self, trivy_report: dict, image: str) -> List[Dict[str, Any]]:
        """Flatten Trivy SchemaVersion 2 JSON into per-CVE finding dicts."""
        findings = []

        for result_block in trivy_report.get('Results', []):
            target = result_block.get('Target', '')
            target_class = result_block.get('Class', '')
            target_type = result_block.get('Type', '')

            for vuln in result_block.get('Vulnerabilities', []):
                cve_id = vuln.get('VulnerabilityID', '')
                if not cve_id:
                    continue

                cvss_raw = vuln.get('CVSS', {})
                cvss_score = None
                cvss_vector = None
                for vendor_data in cvss_raw.values():
                    if isinstance(vendor_data, dict):
                        cvss_score = vendor_data.get('V3Score') or vendor_data.get('V2Score')
                        cvss_vector = vendor_data.get('V3Vector') or vendor_data.get('V2Vector')
                        if cvss_score:
                            break

                findings.append({
                    'cve_id': cve_id,
                    'pkg_name': vuln.get('PkgName', ''),
                    'installed_version': vuln.get('InstalledVersion', ''),
                    'fixed_version': vuln.get('FixedVersion', ''),
                    'severity': vuln.get('Severity', 'UNKNOWN'),
                    'title': vuln.get('Title', ''),
                    'description': vuln.get('Description', ''),
                    'primary_url': vuln.get('PrimaryURL', ''),
                    'references': vuln.get('References', []),
                    'cvss': cvss_raw,
                    'cvss_score': cvss_score,
                    'cvss_vector': cvss_vector,
                    'target': target,
                    'target_class': target_class,
                    'target_type': target_type,
                    'image': image,
                    'data_source': vuln.get('DataSource', {}),
                    'pkg_path': vuln.get('PkgPath', ''),
                    'status': vuln.get('Status', ''),
                    'published_date': vuln.get('PublishedDate', ''),
                    'last_modified_date': vuln.get('LastModifiedDate', ''),
                    'severity_source': vuln.get('SeveritySource', ''),
                })

        logger.info(
            "Parsed %d CVE findings from Trivy report for %s",
            len(findings), image,
        )
        return findings

    def extract_resource_info(self, finding: dict, check_external_id: Optional[str] = None) -> Dict[str, Any]:
        """Extract standardized resource info from a flattened Trivy CVE finding."""
        image = finding.get('image', '')
        pkg = finding.get('pkg_name', '')
        installed = finding.get('installed_version', '')
        fixed = finding.get('fixed_version', '')

        severity = _SEV_MAP.get(
            finding.get('severity', '').upper(), 'Medium'
        )

        image_repo = _strip_image_tag(image)
        resource_id = f"{image_repo}:{pkg}:{installed}"
        fix_info = f" (fix: {fixed})" if fixed else " (no fix available)"
        resource_name = f"{pkg} {installed}{fix_info}"

        return {
            'resource_id': resource_id,
            'resource_name': resource_name,
            'resource_type': 'container-image',
            'compartment_id': None,
            'region': None,
            'deep_link': finding.get('primary_url', ''),
            'severity': severity,
        }

    @staticmethod
    def build_ci_metadata(data: dict) -> Dict[str, Any]:
        """Extract CI/CD provenance from the ingestion request envelope."""
        return {
            'image': data.get('image', ''),
            'branch': data.get('branch') or data.get('git_branch', ''),
            'service': data.get('service', ''),
            'version': data.get('version', ''),
            'build_number': data.get('build_number', ''),
            'build_url': data.get('build_url') or data.get('ci_job', ''),
            'microproduct': data.get('microproduct', ''),
            'git_repo': data.get('git_repo', ''),
            'git_commit': data.get('git_commit', ''),
            'git_author': data.get('git_author', ''),
            'job_name': data.get('job_name', ''),
            'build_timestamp': data.get('build_timestamp', ''),
            'triggered_by': data.get('triggered_by', ''),
        }

    def build_finding_details(self, finding: dict, ci_metadata: Optional[Dict] = None) -> Dict[str, Any]:
        """Build the finding_details JSONB payload for storage."""
        details = {
            'cve_id': finding.get('cve_id'),
            'pkg_name': finding.get('pkg_name'),
            'installed_version': finding.get('installed_version'),
            'fixed_version': finding.get('fixed_version'),
            'image': finding.get('image'),
            'image_repo': _strip_image_tag(finding.get('image', '')),
            'target': finding.get('target'),
            'target_class': finding.get('target_class'),
            'target_type': finding.get('target_type'),
            'description': finding.get('description', ''),
            'primary_url': finding.get('primary_url', ''),
            'cvss': finding.get('cvss'),
            'cvss_score': finding.get('cvss_score'),
            'cvss_vector': finding.get('cvss_vector'),
            'references': finding.get('references', [])[:10],
            'published_date': finding.get('published_date', ''),
            'last_modified_date': finding.get('last_modified_date', ''),
            'severity_source': finding.get('severity_source', ''),
            'data_source': finding.get('data_source', {}),
            'pkg_path': finding.get('pkg_path'),
            'vuln_status': finding.get('status'),
        }

        if ci_metadata:
            details['discovered_in'] = ci_metadata
            details['last_seen_in'] = ci_metadata

        return details
