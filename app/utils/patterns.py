"""
Pattern matching utilities for include/exclude rules
"""

import os
from typing import List, Optional
from pathspec import PathSpec
from pathspec.patterns import GitWildMatchPattern


class PatternMatcher:
    """Handles include/exclude pattern matching using pathspec."""

    def __init__(self, patterns: List[str], case_sensitive: Optional[bool] = None):
        """
        Initialize pattern matcher.

        Args:
            patterns: List of gitignore-style patterns
            case_sensitive: Force case sensitivity (currently not supported by pathspec)
        """
        # Note: pathspec library doesn't support case_sensitive parameter
        # GitWildMatchPattern handles case sensitivity based on the pattern syntax
        self.spec = PathSpec.from_lines(
            GitWildMatchPattern,
            patterns
        )

    def matches(self, path: str) -> bool:
        """
        Check if a path matches any of the patterns.

        Args:
            path: Path to check (relative to scan root)

        Returns:
            True if path matches any pattern
        """
        # Normalize path separators for cross-platform compatibility
        normalized_path = path.replace('\\', '/')
        return self.spec.match_file(normalized_path)

    @staticmethod
    def create_from_text(text: str, case_sensitive: Optional[bool] = None) -> 'PatternMatcher':
        """
        Create a PatternMatcher from newline-separated text.

        Args:
            text: Newline-separated pattern text
            case_sensitive: Force case sensitivity

        Returns:
            PatternMatcher instance
        """
        patterns = [line.strip() for line in text.split('\n') if line.strip()]
        return PatternMatcher(patterns, case_sensitive)


class IncludeExcludeFilter:
    """Combines include and exclude patterns for filtering."""

    def __init__(self,
                 include_patterns: Optional[List[str]] = None,
                 exclude_patterns: Optional[List[str]] = None,
                 case_sensitive: Optional[bool] = None):
        """
        Initialize filter.

        Args:
            include_patterns: Patterns to include (if None, include all)
            exclude_patterns: Patterns to exclude (always applied)
            case_sensitive: Force case sensitivity
        """
        self.include_matcher = None
        if include_patterns:
            self.include_matcher = PatternMatcher(include_patterns, case_sensitive)

        self.exclude_matcher = None
        if exclude_patterns:
            self.exclude_matcher = PatternMatcher(exclude_patterns, case_sensitive)

    def should_include(self, path: str) -> bool:
        """
        Determine if a path should be included.

        Args:
            path: Path to check (relative to scan root)

        Returns:
            True if path should be included
        """
        # Always exclude if matches exclude patterns
        if self.exclude_matcher and self.exclude_matcher.matches(path):
            return False

        # If include patterns specified, must match at least one
        if self.include_matcher:
            return self.include_matcher.matches(path)

        # No include patterns = include everything (except excluded)
        return True

    @staticmethod
    def create_from_text(include_text: str = "",
                        exclude_text: str = "",
                        case_sensitive: Optional[bool] = None) -> 'IncludeExcludeFilter':
        """
        Create filter from text inputs.

        Args:
            include_text: Newline-separated include patterns
            exclude_text: Newline-separated exclude patterns
            case_sensitive: Force case sensitivity

        Returns:
            IncludeExcludeFilter instance
        """
        include_patterns = None
        if include_text.strip():
            include_patterns = [line.strip() for line in include_text.split('\n') if line.strip()]

        exclude_patterns = None
        if exclude_text.strip():
            exclude_patterns = [line.strip() for line in exclude_text.split('\n') if line.strip()]

        return IncludeExcludeFilter(include_patterns, exclude_patterns, case_sensitive)


def normalize_path(path: str, root: str) -> str:
    """
    Normalize path relative to root for pattern matching.

    Args:
        path: Absolute path to normalize
        root: Root path

    Returns:
        Normalized relative path
    """
    try:
        return os.path.relpath(path, root)
    except ValueError:
        # Paths on different drives on Windows
        return path
