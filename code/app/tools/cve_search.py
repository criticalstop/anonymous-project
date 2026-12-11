import json
import re
import os
from jsonschema import ValidationError, RefResolver
from typing import Dict, List, Any, Tuple
from pathlib import Path

class CVEParser:
    """CVE记录中CNAContainer（cnaPublishedContainer）解析器（支持批量目录遍历）"""
    
    def __init__(self, schema_path: str|Path, root_dir: str|Path):
        """
        初始化解析器，加载CVE JSON Schema并配置引用解析器
        :param schema_path: CVE_Record_Format.json文件路径
        """
        self.schema = self._load_schema(schema_path)
        self.definitions = self.schema.get("definitions", {})
        self.uuid_pattern = self.definitions.get("uuidType", {}).get("pattern", "")
        self.root_dir = root_dir
        assert os.path.exists(root_dir)
        
        # 配置引用解析器（解决内部$ref解析问题）
        self.resolver = RefResolver(
            base_uri=f"file://{schema_path}",
            referrer=self.schema
        )
        
        # 禁用外部文件引用验证（解决file:tags/xxx.json缺失问题）
        self.skip_external_ref = True


    def _load_schema(self, schema_path: str) -> Dict[str, Any]:
        """加载CVE JSON Schema文件"""
        try:
            with open(schema_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except FileNotFoundError:
            raise ValueError(f"Schema文件不存在：{schema_path}")
        except json.JSONDecodeError:
            raise ValueError(f"Schema文件格式错误，无法解析JSON：{schema_path}")

    def validate_cna_container(self, cna_container: Dict[str, Any]) -> bool:
        """
        验证CNAContainer数据是否符合Schema规范
        :param cna_container: 待验证的CNAContainer字典
        :return: 验证通过返回True，否则抛异常
        """
        # 0. 查看该漏洞是否被拒绝
        if "rejectedReasons" in cna_container:
            raise ValidationError(f"被拒绝的漏洞")
        # 1. 先验证核心必填字段（基于CVE规则）
        required_fields = ["providerMetadata", "descriptions", "affected", "references"]
        missing_fields = [f for f in required_fields if f not in cna_container]
        if missing_fields:
            raise ValidationError(f"缺失必填字段：{missing_fields}")
        
        # 2. 验证providerMetadata中的orgId格式（基于uuidType规则）
        org_id = cna_container["providerMetadata"].get("orgId", "")
        if org_id and not re.match(self.uuid_pattern, org_id):
            raise ValidationError(f"orgId格式不符合UUID v4规则：{org_id}")
        
        # 3. 简化子结构验证（跳过外部文件引用，保证核心功能）
        for ref in cna_container.get("references", []):
            if "url" not in ref:
                raise ValidationError(f"Reference缺失必填字段'url'：{ref}")
            url = ref.get("url", "")
            if not (url.startswith("http://") or url.startswith("https://") or url.startswith("ftp://")):
                raise ValidationError(f"Reference的url格式不合法：{url}")
        
        # 4. 可选：验证CVSS metrics核心字段（如果存在）
        metrics = cna_container.get("metrics", [])
        for metric in metrics:
            cvss_keys = ["cvssV2", "cvssV30", "cvssV31"]
            for key in cvss_keys:
                if key in metric:
                    cvss_data = metric[key]
                    # 检查baseScore是否为数字
                    if "baseScore" in cvss_data and not isinstance(cvss_data["baseScore"], (int, float)):
                        raise ValidationError(f"CVSS {key}的baseScore不是数字：{cvss_data['baseScore']}")
                    # 检查vectorString格式（简单验证，以CVSS开头）
                    if "vectorString" in cvss_data and cvss_data["vectorString"] and not cvss_data["vectorString"].startswith("CVSS:"):
                        raise ValidationError(f"CVSS {key}的vectorString格式不合法：{cvss_data['vectorString']}")

        return True

    def _parse_cvss_metrics(self, metrics: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        解析CVSS评分、评级、向量字符串（支持V2/V3.0/V3.1等版本）
        :param metrics: CNA容器中的metrics字段列表
        :return: 结构化的CVSS指标列表
        """
        parsed_cvss = []
        if not metrics:
            return parsed_cvss
        
        for metric in metrics:
            # 识别CVSS版本（优先匹配高版本）
            cvss_version = None
            cvss_data = None
            if "cvssV31" in metric:
                cvss_version = "3.1"
                cvss_data = metric["cvssV31"]
            elif "cvssV30" in metric:
                cvss_version = "3.0"
                cvss_data = metric["cvssV30"]
            elif "cvssV2" in metric:
                cvss_version = "2.0"
                cvss_data = metric["cvssV2"]
            
            if not cvss_data:
                continue
            
            # 提取核心字段（评分、评级、向量字符串）
            parsed_metric = {
                "cvss_version": cvss_version,
                "base_score": cvss_data.get("baseScore"),  # CVSS基础评分
                "base_severity": cvss_data.get("baseSeverity"),  # CVSS基础评级（Critical/High/Medium/Low等）
                "vector_string": cvss_data.get("vectorString"),  # CVSS向量字符串
                "exploitability_score": cvss_data.get("exploitabilityScore"),  # 可利用性评分（可选）
                "impact_score": cvss_data.get("impactScore"),  # 影响评分（可选）
                "attack_vector": cvss_data.get("attackVector"),  # 攻击向量（可选，仅V3+）
                "attack_complexity": cvss_data.get("attackComplexity")  # 攻击复杂度（可选，仅V3+）
            }
            parsed_cvss.append(parsed_metric)
        
        return parsed_cvss

    def _parse_single_cna(self, cna_container: Dict[str, Any], vuln_id: str = "") -> Dict[str, Any]:
        """
        解析单个CNAContainer的全部内容
        :param cna_container: 原始CNAContainer字典
        :param vuln_id: 漏洞编号（从文件名提取）
        :return: 结构化解析结果
        """
        # 1. 验证数据合法性
        self.validate_cna_container(cna_container)
        if "title" in cna_container.keys():
            desc = " : ".join([cna_container.get("title", ""),self._parse_english_description(cna_container.get("descriptions", []))])
        else:
            desc = self._parse_english_description(cna_container.get("descriptions", []))
        # 2. 解析核心字段（保留全部CNA内容，新增CVSS解析）
        parsed_data = {
            "vuln_id": vuln_id,  # 新增漏洞编号（关联原始文件）
            "description": desc,
            "affected_products": self._parse_affected_products(cna_container.get("affected", [])),
            "references": self._parse_references(cna_container.get("references", [])),
            "problem_types": self._parse_problem_types(cna_container.get("problemTypes", [])),
            "cvss_metrics": self._parse_cvss_metrics(cna_container.get("metrics", []))  # 新增CVSS指标解析
        }
        return parsed_data

    def _parse_english_description(self, descriptions: List[Dict[str, Any]]) -> str:
        """只解析lang=en的英文描述"""
        for desc in descriptions:
            if desc.get("lang", "").lower() == "en":
                return desc.get("value", "")
        return ""

    def _parse_affected_products(self, affected: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """解析受影响产品（过滤无效的 n/a 供应商，并统一产品名称键）"""
        parsed_products = []
        for item in affected:
            vendor = item.get("vendor", "")
            
            # 1. 过滤 vendor 值为 n/a, N/A, 甚至空值的结果
            if not vendor or str(vendor).strip().lower() == "n/a":
                continue
                
            # 2. 统一键名：官方 Schema 使用 'product'，为了兼容不同的原始数据写法，
            # 这里同时尝试获取 'product' 和 'product_name'，并统一存为 'product' 键
            product_value = item.get("product") or item.get("product_name") or ""
            
            parsed_product = {
                "vendor": vendor,
                "product": product_value,  # 统一使用 product 作为键名输出
                "package_info": {
                    "collection_url": item.get("collectionURL"),
                    "package_name": item.get("packageName"),
                    "package_url": item.get("packageURL")
                },
                "cpes": item.get("cpes", []),
                "modules": item.get("modules", []),
                "program_files": item.get("programFiles", []),
                "program_routines": item.get("programRoutines", []),
                "platforms": item.get("platforms", []),
                "repo": item.get("repo"),
                "default_status": item.get("defaultStatus", "unknown"),
                "versions": self._parse_product_versions(item.get("versions", []))
            }
            parsed_products.append(parsed_product)
        return parsed_products

    def _parse_product_versions(self, versions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """解析产品版本及漏洞状态（保留完整范围信息）"""
        parsed_versions = []
        for version in versions:
            parsed_version = {
                "version": version.get("version"),
                "status": version.get("status"),
                "version_type": version.get("versionType"),
                "range_limit": {
                    "less_than": version.get("lessThan"),
                    "less_than_or_equal": version.get("lessThanOrEqual")
                },
                "changes": [
                    {
                        "at_version": change.get("at"),
                        "new_status": change.get("status")
                    }
                    for change in version.get("changes", [])
                ]
            }
            parsed_versions.append(parsed_version)
        return parsed_versions

    def _parse_references(self, references: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """解析参考链接（保留完整标签信息）"""
        return [
            {
                "url": ref.get("url"),
                "name": ref.get("name", ""),
                "tags": ref.get("tags", [])
            }
            for ref in references
        ]

    def _parse_problem_types(self, problem_types: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """修正problem_types解析（必填lang/description，可选cweid/type/references）"""
        parsed_problem_types = []
        for pt in problem_types:
            for desc in pt.get("descriptions", []):
                # 验证必填字段
                if not (desc.get("lang") and desc.get("description")):
                    raise ValidationError("problem_types缺失必填字段：lang或description")
                
                parsed_problem = {
                    "lang": desc.get("lang"),
                    "description": desc.get("description"),
                    "cweid": desc.get("cweId"),  # 对应schema中的cweId
                    "type": desc.get("type"),
                    "references": ", ".join([str(ref) for ref in desc.get("references", [])])  # 数组转字符串
                }
                parsed_problem_types.append(parsed_problem)
        return parsed_problem_types

    def search_cve(self,cve_id: str) -> Dict[str,Any]:
        m = re.search(r"cve-(\d{4})-(\d+)",cve_id.lower())
        if not m.group() or len(m.groups())!=2:
            return {"error":"invalid search format"}
        try:
            file_path = os.path.join(self.root_dir,m.group(1),m.group(2)[:-3]+"xxx",cve_id.upper()+".json")
            #读取json文件
            with open(file_path, "r", encoding="utf-8") as f:
                cve_record = json.load(f)
            
            #提取containers->cna字段
            cna_container = cve_record.get("containers", {}).get("cna")
            if not cna_container:
                return {"error":"json file format is invalid"}
            
            #解析CNA内容
            parsed_result = self._parse_single_cna(cna_container, cve_id)
            return parsed_result
        except Exception as e:
            if not (hasattr(e, 'message') and e.message == '被拒绝的漏洞'):
                return {"error":"cve has been rejected"}
            else:
                return {"error":"unknown error"}

# -------------------------- 示例使用 --------------------------
if __name__ == "__main__":
    # 配置参数（请根据实际情况修改）

    SCHEMA_PATH = os.path.join(os.path.dirname(__file__),"../../cvelistV5/CVE_Record_Format.json") # CVE Schema文件路径
    DATA_ROOT_DIR = os.path.join(os.path.dirname(__file__),"../../cvelistV5/cves") # 数据集根目录（1999-2025文件夹的上级目录）

    parser = CVEParser(SCHEMA_PATH,DATA_ROOT_DIR)
    print(parser.search_cve("CVe-2025-24813"))
        