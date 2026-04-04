export interface CIEnvironment {
  name: string;
  detected: boolean;
  branch?: string;
  commitSha?: string;
  prNumber?: string;
  buildUrl?: string;
}

export function detectCI(): CIEnvironment | null {
  // GitHub Actions
  if (process.env['GITHUB_ACTIONS'] === 'true') {
    return {
      name: 'github-actions',
      detected: true,
      branch: process.env['GITHUB_REF_NAME'],
      commitSha: process.env['GITHUB_SHA'],
      prNumber: process.env['GITHUB_EVENT_NAME'] === 'pull_request'
        ? process.env['GITHUB_REF']?.split('/')[2]
        : undefined,
      buildUrl: `${process.env['GITHUB_SERVER_URL']}/${process.env['GITHUB_REPOSITORY']}/actions/runs/${process.env['GITHUB_RUN_ID']}`,
    };
  }

  // GitLab CI
  if (process.env['GITLAB_CI'] === 'true') {
    return {
      name: 'gitlab-ci',
      detected: true,
      branch: process.env['CI_COMMIT_BRANCH'],
      commitSha: process.env['CI_COMMIT_SHA'],
      buildUrl: process.env['CI_JOB_URL'],
    };
  }

  // Jenkins
  if (process.env['JENKINS_URL']) {
    return {
      name: 'jenkins',
      detected: true,
      branch: process.env['GIT_BRANCH'],
      commitSha: process.env['GIT_COMMIT'],
      buildUrl: process.env['BUILD_URL'],
    };
  }

  // CircleCI
  if (process.env['CIRCLECI'] === 'true') {
    return {
      name: 'circleci',
      detected: true,
      branch: process.env['CIRCLE_BRANCH'],
      commitSha: process.env['CIRCLE_SHA1'],
      buildUrl: process.env['CIRCLE_BUILD_URL'],
    };
  }

  // Travis CI
  if (process.env['TRAVIS'] === 'true') {
    return {
      name: 'travis-ci',
      detected: true,
      branch: process.env['TRAVIS_BRANCH'],
      commitSha: process.env['TRAVIS_COMMIT'],
      buildUrl: process.env['TRAVIS_BUILD_WEB_URL'],
    };
  }

  // Azure DevOps
  if (process.env['TF_BUILD'] === 'True') {
    return {
      name: 'azure-devops',
      detected: true,
      branch: process.env['BUILD_SOURCEBRANCH'],
      commitSha: process.env['BUILD_SOURCEVERSION'],
      buildUrl: process.env['SYSTEM_COLLECTIONURI'],
    };
  }

  // Bitbucket Pipelines
  if (process.env['BITBUCKET_BUILD_NUMBER']) {
    return {
      name: 'bitbucket-pipelines',
      detected: true,
      branch: process.env['BITBUCKET_BRANCH'],
      commitSha: process.env['BITBUCKET_COMMIT'],
    };
  }

  // Generic CI detection
  if (process.env['CI'] === 'true' || process.env['CI'] === '1') {
    return { name: 'generic-ci', detected: true };
  }

  return null;
}
