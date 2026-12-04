// Human login -> target application -> PAM STS -> GetCallerIdentity. Never log credentials.
const fs = require('node:fs/promises');
const { IDaaSCredentialProviderFactory } = require('@cloud-idaas/core-sdk');
const {
  createAlibabaCloudCredentialsProvider,
} = require('@cloud-idaas/akless-alibabacloud-adapter');
const { Config } = require('@alicloud/openapi-client');
const StsClient = require('@alicloud/sts20150401').default;

async function main() {
  const factory = new IDaaSCredentialProviderFactory();
  let provider;
  try {
    const configuration = JSON.parse(
      await fs.readFile(process.env.CLOUD_IDAAS_CONFIG_PATH, 'utf8'),
    );
    if (!process.env.ALIBABA_CLOUD_ROLE_ARN || !process.env.ALIBABA_CLOUD_STS_ENDPOINT)
      throw new Error('Role and regional STS endpoint are required');
    await factory.init(configuration);
    provider = createAlibabaCloudCredentialsProvider(process.env.ALIBABA_CLOUD_ROLE_ARN, {
      credentialProvider: await factory.getIDaaSCredentialProvider(),
      developerApiEndpoint: configuration.developerApiEndpoint,
      idaasInstanceId: configuration.idaasInstanceId,
    });
    const credentials = await provider.getCredentials();
    const client = new StsClient(
      new Config({
        accessKeyId: credentials.accessKeyId,
        accessKeySecret: credentials.accessKeySecret,
        securityToken: credentials.securityToken,
        endpoint: process.env.ALIBABA_CLOUD_STS_ENDPOINT,
        protocol: 'https',
      }),
    );
    const response = await client.getCallerIdentity();
    const expected = process.env.ALIBABA_CLOUD_ROLE_ARN.replace(':role/', ':assumed-role/') + '/';
    if (!response.body?.arn?.startsWith(expected))
      throw new Error('Caller identity returned a different role');
    console.log('GetCallerIdentity confirmed the expected Akless role.');
  } finally {
    provider?.close();
    await factory.close();
  }
}
main().catch(() => {
  console.error('Human federation verification failed; check configuration and authorization');
  process.exitCode = 1;
});
