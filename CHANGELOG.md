# Changelog

## [4.2.0](https://github.com/7K-Inari/inari-server/compare/v4.1.7...v4.2.0) (2026-12-23)


### Features

* **audit:** add canonical event filters and keyset pagination ([#266](https://github.com/7K-Inari/inari-server/issues/266)) ([dd20bee](https://github.com/7K-Inari/inari-server/commit/dd20bee55dd5eda4cbc83d1240cc1697d01547a7))
* **audit:** replace NATS with PostgreSQL event workers ([#262](https://github.com/7K-Inari/inari-server/issues/262)) ([395d04e](https://github.com/7K-Inari/inari-server/commit/395d04ebd0934529fabc7fe50b76f74b662da0e9))
* **authz:** rebuild authorization recovery and readiness ([#265](https://github.com/7K-Inari/inari-server/issues/265)) ([4b60b0e](https://github.com/7K-Inari/inari-server/commit/4b60b0e81ffcff52519ad70d566e1e3531f8ec1d))
* compose NATS-free control-plane runtime ([#269](https://github.com/7K-Inari/inari-server/issues/269)) ([d2f91fc](https://github.com/7K-Inari/inari-server/commit/d2f91fc022949ef03f7f3337a016655d5790f28d))
* **extensionhost:** require extension contract declarations ([#270](https://github.com/7K-Inari/inari-server/issues/270)) ([ae448cb](https://github.com/7K-Inari/inari-server/commit/ae448cbfa02863fb234440ac0e2f16a424194c1e))
* harden PostgreSQL, Keycloak, and secret recovery ([#268](https://github.com/7K-Inari/inari-server/issues/268)) ([df33bec](https://github.com/7K-Inari/inari-server/commit/df33becce9b7ea24d16bee38bc0cb78fb5fe009b))


### Bug Fixes

* **deps:** adopt inari-api v0.9.0 validation ([#272](https://github.com/7K-Inari/inari-server/issues/272)) ([14c0de3](https://github.com/7K-Inari/inari-server/commit/14c0de3fc2bad645ce1104fdc6dee427b779537b))


### Performance Improvements

* **agentgateway:** replace command polling with wakeups ([#261](https://github.com/7K-Inari/inari-server/issues/261)) ([0d3998a](https://github.com/7K-Inari/inari-server/commit/0d3998a1f6b6c14e31322c5ad9479aa751857295))


### Code Refactoring

* **api:** remove legacy REST compatibility surfaces ([#267](https://github.com/7K-Inari/inari-server/issues/267)) ([cf47596](https://github.com/7K-Inari/inari-server/commit/cf475961046f98a9df57d1d4f48556574e5469b0))
* **server:** deduplicate internal helpers and rendering ([#254](https://github.com/7K-Inari/inari-server/issues/254)) ([e4c019a](https://github.com/7K-Inari/inari-server/commit/e4c019a1a359792795dfa2ff52f394da36aee3a9))

## [4.1.7](https://github.com/7K-Inari/inari-server/compare/v4.1.6...v4.1.7) (2026-12-16)


### Bug Fixes

* drain HTTP traffic before shutdown ([59d2387](https://github.com/7K-Inari/inari-server/commit/59d2387ed8037a3513ba268406065967b849531c))
* drain HTTP traffic before shutdown ([28a9c20](https://github.com/7K-Inari/inari-server/commit/28a9c20e894a941260e5f1b47fbddffafb0435fb))
* drain HTTP traffic before shutdown ([#250](https://github.com/7K-Inari/inari-server/issues/250)) ([59d2387](https://github.com/7K-Inari/inari-server/commit/59d2387ed8037a3513ba268406065967b849531c))

## [4.1.6](https://github.com/7K-Inari/inari-server/compare/v4.1.5...v4.1.6) (2026-12-15)


### Bug Fixes

* reject malformed API inputs without server errors ([9504173](https://github.com/7K-Inari/inari-server/commit/95041737cac0363d52a1d5dd7c661c4621ad3aeb))
* reject malformed text without server errors ([5390fab](https://github.com/7K-Inari/inari-server/commit/5390fab0372133f63de65aa5be88bd00a7de9a49))
* validate cluster labels and avoid seat lock starvation ([8250d2a](https://github.com/7K-Inari/inari-server/commit/8250d2a8816d9f6f00e4e0eaa2a5d273bce205ad))
* validate fuzz filters and encode audit JSON ([0f12d6e](https://github.com/7K-Inari/inari-server/commit/0f12d6ebb18a91e061947a99cc66106009f4ce00))
* validate redirect URIs and map git config conflicts ([e062e03](https://github.com/7K-Inari/inari-server/commit/e062e03cebf4cfa5933386f801ded3fe42109504))

## [4.1.5](https://github.com/7K-Inari/inari-server/compare/v4.1.4...v4.1.5) (2026-12-10)


### Bug Fixes

* align IdP compat empty response schema ([65a0295](https://github.com/7K-Inari/inari-server/commit/65a0295b88c6c9d9ac242ae663b2b86a4dc46313))
* align IdP compat empty response schema ([#217](https://github.com/7K-Inari/inari-server/issues/217)) ([2a74e6c](https://github.com/7K-Inari/inari-server/commit/2a74e6c86ed4d14086cb61b2bef6f3688fe98983))
* map duplicate tenant and cluster-set creation to 409 ([#243](https://github.com/7K-Inari/inari-server/issues/243)) ([3c04d57](https://github.com/7K-Inari/inari-server/commit/3c04d57c052bfcf8c785ca88a95fd245dd92f3da))
* normalize valid UUID and timestamp inputs ([c0045e8](https://github.com/7K-Inari/inari-server/commit/c0045e877652ff1bb93845862df443ee3677b8f8))
* reject control characters in identity inputs ([c3ad6b8](https://github.com/7K-Inari/inari-server/commit/c3ad6b8024ca5c273b5cd9c5778164a2171ccde0))
* return 400/404 for malformed semantic input ([#219](https://github.com/7K-Inari/inari-server/issues/219)) ([d08a22a](https://github.com/7K-Inari/inari-server/commit/d08a22a76fd39a5afac473427032e8814969b820))
* return 404 for missing catalog visibility items ([c5da149](https://github.com/7K-Inari/inari-server/commit/c5da1498c697f0a4da41e85a7d970149a470459f))
* tighten semantic validation boundaries ([75cc857](https://github.com/7K-Inari/inari-server/commit/75cc857b908ef0c414d4b05944f3f861df2a8674))
* validate approval ids before lookup ([9b9d354](https://github.com/7K-Inari/inari-server/commit/9b9d3549bb4934409387db04e81ef0f01eca03cb))
* validate audit timestamp filters ([6c0f7a5](https://github.com/7K-Inari/inari-server/commit/6c0f7a50a939f7aa032433b5bca372c4f6606a54))
* validate identity provider issuer URLs ([bbc5c5a](https://github.com/7K-Inari/inari-server/commit/bbc5c5a1cf007e78c5886a0801e5a45654716e92))

## [4.1.4](https://github.com/7K-Inari/inari-server/compare/v4.1.3...v4.1.4) (2026-12-09)


### Bug Fixes

* **scaffold:** resolve source IDs in later steps ([b3a5dbb](https://github.com/7K-Inari/inari-server/commit/b3a5dbbcc3df62c37959b51ee6799271d8a06c3f))
* **scaffold:** resolve source IDs in later steps ([59e9182](https://github.com/7K-Inari/inari-server/commit/59e91828fa5d4de230785a9d4452d0e8e4ab3b88))

## [4.1.3](https://github.com/7K-Inari/inari-server/compare/v4.1.2...v4.1.3) (2026-12-09)


### Bug Fixes

* **scaffold:** preserve phases in manifest comparison ([bee415b](https://github.com/7K-Inari/inari-server/commit/bee415baa1e6117012674f7cdf343cfd83825b45))
* **scaffold:** preserve phases in manifest comparison ([a02c7d1](https://github.com/7K-Inari/inari-server/commit/a02c7d1d33759d2d02b7e8740df045c9d07a2ff7))

## [4.1.2](https://github.com/7K-Inari/inari-server/compare/v4.1.1...v4.1.2) (2026-12-09)


### Bug Fixes

* **scaffold:** compare JSONB manifests semantically ([66058cf](https://github.com/7K-Inari/inari-server/commit/66058cfef2fd2551e9c106a25a93139bfc92d4e1))
* **scaffold:** compare JSONB manifests semantically ([49202c4](https://github.com/7K-Inari/inari-server/commit/49202c4a85cd578d7093f352aab9bddd582bcb61))

## [4.1.1](https://github.com/7K-Inari/inari-server/compare/v4.1.0...v4.1.1) (2026-12-01)


### Bug Fixes

* qualify resource target list columns ([9bc67a8](https://github.com/7K-Inari/inari-server/commit/9bc67a8c8287bf3abcb7f5a340d167b1cb6ef8bc))
* qualify resource target list columns ([b31f9b8](https://github.com/7K-Inari/inari-server/commit/b31f9b84d670da1dd3623a0d17efecf73e9da8de))

## [4.1.0](https://github.com/7K-Inari/inari-server/compare/v4.0.0...v4.1.0) (2026-11-29)


### Features

* accept trusted KRO Grafana target evidence ([3803789](https://github.com/7K-Inari/inari-server/commit/3803789ec64e33b4f7838b590508964b38d20484))
* add deployment and Grafana target providers ([ab3c0f0](https://github.com/7K-Inari/inari-server/commit/ab3c0f0b5c4f462cb6c55ea5231a9eb266d129d9))
* add deployment plan service and Helm execution ([a3894ca](https://github.com/7K-Inari/inari-server/commit/a3894caada21094a0324437d6deff48754d62063))
* add deployment-time observability plans ([2506833](https://github.com/7K-Inari/inari-server/commit/2506833141aef980522d065fc4e2f96b2bd76933))
* add generic external audit ingestion ([f488850](https://github.com/7K-Inari/inari-server/commit/f488850e76c831dc8c4197b272424674ad974328))
* add generic org resource-target resolver ([e40fd2d](https://github.com/7K-Inari/inari-server/commit/e40fd2de85f3d6b6e11f69523c5ec667a0c6ca8f))
* add generic plan limits and service tenant provisioning ([50312db](https://github.com/7K-Inari/inari-server/commit/50312db2e322b1b9f3f9f4b2a14bee408edeb852))
* add generic plan limits and service tenant provisioning ([6a03aaf](https://github.com/7K-Inari/inari-server/commit/6a03aafa44c05f053e2bb38f6908f826d82cc31f))
* add observability render and link primitives ([fd1c1dd](https://github.com/7K-Inari/inari-server/commit/fd1c1dd78db68dc858890255e9eba2781431d276))
* add RBAC-enforced resource target resolver ([7d1a2bc](https://github.com/7K-Inari/inari-server/commit/7d1a2bc3da5218a472ac4cb213c50d02225f7d3c))
* add resource target migration and deployment backfill ([04c68dc](https://github.com/7K-Inari/inari-server/commit/04c68dc12807139c5db526072e45f0d0b2f36bd1))
* add resource target store and revocation fence ([a98ecb7](https://github.com/7K-Inari/inari-server/commit/a98ecb76023c8cfee77d382730019d83d9714bac))
* add self-service environment verification ([5dd5a5b](https://github.com/7K-Inari/inari-server/commit/5dd5a5b2597f8c546efed1ea59b16db051e15a10))
* authorize generic audit service ingestion ([73ec7f4](https://github.com/7K-Inari/inari-server/commit/73ec7f4af157100345e0eb5999dfb205d10ba245))
* **catalog:** admit exact signed smoke suites ([1272ab2](https://github.com/7K-Inari/inari-server/commit/1272ab29023c2a9d35f08e1497002e9c73aa9a95))
* complete deployment plan authorization and execution ([c0d0e58](https://github.com/7K-Inari/inari-server/commit/c0d0e58f925654800ac8e411a9c00e285d911f9b))
* consume observability readiness evidence ([81ebec8](https://github.com/7K-Inari/inari-server/commit/81ebec882febd60ac150ce9feb8731224b510e57))
* enforce deployment target grants in orchestrator ([99194a6](https://github.com/7K-Inari/inari-server/commit/99194a6a765a228f3d4c1d7e750ff9a7cea71a4a))
* enforce feature gates and zone vending limits ([accf54a](https://github.com/7K-Inari/inari-server/commit/accf54a633b86eca904d3148fcc4dbeed0300af8))
* enforce generic cluster and seat limits ([31765b1](https://github.com/7K-Inari/inari-server/commit/31765b1e75130bacdd6a9c87ddae05d26f1ad4df))
* enforce plan limits and zone vending gates ([cfb763c](https://github.com/7K-Inari/inari-server/commit/cfb763c4b12fb42560964157c951549bd2bd1bc6))
* expose admitted digest in deploy results ([345e4c5](https://github.com/7K-Inari/inari-server/commit/345e4c57554d5106fae44b2c74a7584198809b55))
* expose deployment plan REST surface ([3f780b2](https://github.com/7K-Inari/inari-server/commit/3f780b258bea24839e284e87a0a21eeba56b7cd9))
* expose org resource targets through REST ([9cbff45](https://github.com/7K-Inari/inari-server/commit/9cbff45c5009b2d3ad10ac052ba4855f0cc07d6c))
* **extensions:** add server contract policy ([dc58dfe](https://github.com/7K-Inari/inari-server/commit/dc58dfe8eff9be9c761e9d8ccc2d35cd9f09e455))
* **extensions:** advertise supported contracts ([42794de](https://github.com/7K-Inari/inari-server/commit/42794de5f3aec84e451561648906bd05032e8821))
* **extensions:** enforce plugin contract compatibility ([d5f929d](https://github.com/7K-Inari/inari-server/commit/d5f929d6fa82b0a42df5a10594a0c987c2f870bd))
* **extensions:** type degraded contract state ([610ea31](https://github.com/7K-Inari/inari-server/commit/610ea3161b4e21914503bcee88a1d0fcc4974777))
* **extensions:** validate and persist contracts ([e482c7d](https://github.com/7K-Inari/inari-server/commit/e482c7dd877f74723709b7ea26f765c2a498d984))
* load strict trusted source configuration ([638b596](https://github.com/7K-Inari/inari-server/commit/638b5969666c17e5fbcefbdc6fd5f7f3b42443ea))
* model resource target grants in OpenFGA ([ebbbf3d](https://github.com/7K-Inari/inari-server/commit/ebbbf3d2af79163dbdcf9a4530b579af9fb3083f))
* normalize signed observability capabilities ([4c18f3e](https://github.com/7K-Inari/inari-server/commit/4c18f3e761ae8c21d1f1d68c7e47bc83611ebbd6))
* **notifications:** deliver deduped verification status events ([d0f6795](https://github.com/7K-Inari/inari-server/commit/d0f6795100e688fbac9ad7d91440e151cf486fef))
* persist deployment observability plans ([54d4390](https://github.com/7K-Inari/inari-server/commit/54d4390556e97b431b87a98b2ef13bc35aea4117))
* persist idempotent external audit events ([0164088](https://github.com/7K-Inari/inari-server/commit/016408841d3480e8850b235eb73ecee7b3095aa8))
* sync trusted sources and admit deploys ([b205053](https://github.com/7K-Inari/inari-server/commit/b205053e260fa7440c409ebe609ec4b078a34c21))
* sync trusted sources and admit deploys ([09211d6](https://github.com/7K-Inari/inari-server/commit/09211d6f056b249a578a5100e610b6480e387ba2))
* synchronize target grants through lifecycle changes ([0a039ba](https://github.com/7K-Inari/inari-server/commit/0a039ba2ebfe2cd9c6b1361c49e2e88ea140de46))
* **verification:** add admitted policy lifecycle and closed gate ([0d79e8c](https://github.com/7K-Inari/inari-server/commit/0d79e8c5b75c962b7fea722e04944159a3663f8c))
* **verification:** add persistence schema and run planning ([68c13a0](https://github.com/7K-Inari/inari-server/commit/68c13a0f3739cb1300df48cf470e460163614948))
* **verification:** add team and platform policy validation ([e29a865](https://github.com/7K-Inari/inari-server/commit/e29a8659c373fde0c98ce1e35f61fbf8cfa3f470))
* **verification:** enforce explicit promotion evidence gates ([655e822](https://github.com/7K-Inari/inari-server/commit/655e82269a747bf01ef6d2b5b96b8b92f6f07bdf))
* **verification:** expose policy and preview REST APIs ([4612265](https://github.com/7K-Inari/inari-server/commit/46122651b7019e896766d9cfec89b0199d657fe7))
* **verification:** gate run log and artifact links ([3b21eed](https://github.com/7K-Inari/inari-server/commit/3b21eed5af71bdfd0c48c8770295ff08ae0fe62a))
* **verification:** ingest authenticated agent run reports ([592ad4c](https://github.com/7K-Inari/inari-server/commit/592ad4c29961489a9056787f8f0e5f626097495a))
* **verification:** persist runs with deterministic dedupe ([843e359](https://github.com/7K-Inari/inari-server/commit/843e3593918a1d2fe7c55401bd345a0a0d88075e))
* **verification:** validate signed suites and workflow safety ([d7867f6](https://github.com/7K-Inari/inari-server/commit/d7867f6986f7dd6d8a95865c7686fbfc702d9c5e))
* verify trusted OCI artifacts and evidence ([458e19e](https://github.com/7K-Inari/inari-server/commit/458e19e33d1095d2dd17797c37188111213ebaed))


### Bug Fixes

* **admission:** enforce fresh UI compatibility ([8f74c4f](https://github.com/7K-Inari/inari-server/commit/8f74c4f3ad8da46213df7570d8d3e6c3b1b0de6d))
* admit artifacts before approval gates ([5752307](https://github.com/7K-Inari/inari-server/commit/5752307b23dcc0a4dd7f806a822d4eab5f505708))
* admit artifacts before fleet rerender ([9d886b1](https://github.com/7K-Inari/inari-server/commit/9d886b1502b38407b76e39cf303569f63c299f58))
* admit seats before creating role anchors ([6c7aa77](https://github.com/7K-Inari/inari-server/commit/6c7aa77c4e5e64424e781998a31c88bd6b7d0d35))
* align evidence application identity ([87e5457](https://github.com/7K-Inari/inari-server/commit/87e5457e74afbc8f762a67f76eb52a40c7fd927e))
* align resource target selection and descriptors ([212ede7](https://github.com/7K-Inari/inari-server/commit/212ede76a67cb46b364ca72bd069656799378503))
* allow disabling stale resource targets ([bf66f56](https://github.com/7K-Inari/inari-server/commit/bf66f5696ef6813b8f880899aa42e27d589ca941))
* allow fresh plans after external gate blocks ([0ec6b03](https://github.com/7K-Inari/inari-server/commit/0ec6b0318775ef5aadd3c14d663d50799fa09331))
* bind observability readiness to existing verification stream ([7e73477](https://github.com/7K-Inari/inari-server/commit/7e734770d297fdf7ea15f055b96cfc8378d9ff2f))
* bind packages to signed index metadata ([8dc6bee](https://github.com/7K-Inari/inari-server/commit/8dc6bee4050746515708c1467c8063c9397c9e22))
* bind readiness evidence to approved selection ([5bb0f6d](https://github.com/7K-Inari/inari-server/commit/5bb0f6d91a1a56fba52a9af337f8fdb24ae9af34))
* cache sigstore trusted material ([3b56cf4](https://github.com/7K-Inari/inari-server/commit/3b56cf4ab542aa65beec510175c0d3a3be2c406f))
* **ci:** map verification integration and lint suites ([d4e2247](https://github.com/7K-Inari/inari-server/commit/d4e224741125fdfa831c28cc8c7531d313cf1b52))
* decode verified attestation predicates ([6059f92](https://github.com/7K-Inari/inari-server/commit/6059f92c43fa57a9df4a6779e9a1c8af26c4e71c))
* enforce deployment environment certificates ([f441fe9](https://github.com/7K-Inari/inari-server/commit/f441fe99fcfb4c7a52b71b4b589f864c40a4a1a9))
* enforce hub environment during source verification ([01fc34c](https://github.com/7K-Inari/inari-server/commit/01fc34cc57bf961fd687474c14e30940405b6b99))
* enforce reviewed application pins through resume ([de3d31e](https://github.com/7K-Inari/inari-server/commit/de3d31e9c1967a2de7bec150072456c1811753d4))
* enforce reviewed plans through readiness and resume ([2a8d350](https://github.com/7K-Inari/inari-server/commit/2a8d3502b55b92a5278ca8726e2ef073d55dd429))
* enforce scaffold identity and retry admission ([d456e32](https://github.com/7K-Inari/inari-server/commit/d456e32c7aa1a471f2b84738ca05436fbfc2839e))
* expose complete trusted source health ([18660df](https://github.com/7K-Inari/inari-server/commit/18660df734d4f6e014784eb1c5cbec9bb935d2dd))
* expose template package versions ([7f8e583](https://github.com/7K-Inari/inari-server/commit/7f8e583433ed35a8197e661db7c00997148696ab))
* **extensions:** close meta response body ([8f2009e](https://github.com/7K-Inari/inari-server/commit/8f2009ec0b03357a7525e8e1e98ef80cb490d661))
* finalize trusted source REST wiring ([dab7c1c](https://github.com/7K-Inari/inari-server/commit/dab7c1c3b65d5f0a83e279d7674472960854906f))
* harden cosign backend verification ([9815fdb](https://github.com/7K-Inari/inari-server/commit/9815fdbf48cda2600804fcb9b4708778c7673412))
* harden observability report consumption ([5feabbd](https://github.com/7K-Inari/inari-server/commit/5feabbd042f8b11356f9016a5e592e0ca008dd6e))
* keep target decoration on transaction connection ([cc48fe1](https://github.com/7K-Inari/inari-server/commit/cc48fe1cf0fe230b1785d5fac0aceb87d3283692))
* make concurrent plan submission idempotent ([38228a2](https://github.com/7K-Inari/inari-server/commit/38228a2594e317806de227f5a73d135beff974c0))
* make resume admission denials terminal ([a7a2a0a](https://github.com/7K-Inari/inari-server/commit/a7a2a0af8405d36094da42d0b18bfebbd9ae2951))
* make trusted source migration irreversible ([2a71cde](https://github.com/7K-Inari/inari-server/commit/2a71cde21ea470e179a8b69b99fde34d0f82187d))
* make verification ingestion atomic and ordered ([1db3591](https://github.com/7K-Inari/inari-server/commit/1db3591cc4d608f06d77f0e83b95b209409dc61e))
* persist trusted template manifests as JSON ([6409b48](https://github.com/7K-Inari/inari-server/commit/6409b4838ae42ab33a7ff1f70010973d72e028f0))
* preserve direct chart digest through approval ([4c63e32](https://github.com/7K-Inari/inari-server/commit/4c63e32a573ed469bedb14bf58fb95f04bfb9175))
* preserve migration and resume integration contracts ([79a3abb](https://github.com/7K-Inari/inari-server/commit/79a3abb6c9675542c7054bdc78b0e87892b82c7d))
* preserve trust gates after resource target rebase ([78be833](https://github.com/7K-Inari/inari-server/commit/78be833cdea662821f87cc424a885fdcd8183353))
* propagate merged Helm registration errors ([c9ff671](https://github.com/7K-Inari/inari-server/commit/c9ff6715a7b20d97267c84c528f6ec4a0d3d0d9c))
* reauthorize org deployments on approval resume ([da266d5](https://github.com/7K-Inari/inari-server/commit/da266d5ae332b1a060782ba8a5b243dbcb4650b2))
* reject blank external audit payloads ([30076f0](https://github.com/7K-Inari/inari-server/commit/30076f0b1a6d27aaf965b3dcfcceb10672c7ed60))
* reject contradictory verified evidence ([5ff5c1d](https://github.com/7K-Inari/inari-server/commit/5ff5c1dcfd002f3eeb0a619a393e2da6418aa7da))
* reject duplicate snapshot versions ([9113a2b](https://github.com/7K-Inari/inari-server/commit/9113a2b763628728b963347693a04d0560d7cea1))
* remove legacy catalog sync remnants ([4003c86](https://github.com/7K-Inari/inari-server/commit/4003c863e7d46c26b5c64e1f31f409ba0f8b66f8))
* retain existing addon route parameters ([c74890c](https://github.com/7K-Inari/inari-server/commit/c74890c8965244014038788d974ec0753e8b077b))
* revalidate selected observability packs ([08680e7](https://github.com/7K-Inari/inari-server/commit/08680e7f07909c564f0bf7e5f978cf8c5d390fe7))
* roll back additive migrations in observability test ([3ea8cb2](https://github.com/7K-Inari/inari-server/commit/3ea8cb2e7890711c6b20c728558445321a94a568))
* scope instance companions to current plan ([2555056](https://github.com/7K-Inari/inari-server/commit/25550562a40a1b524259a9e7621a6b9a7928e311))
* serialize trusted source sync attempts ([0fd9247](https://github.com/7K-Inari/inari-server/commit/0fd9247e059985e068cc96d275ddc1ff18be7d48))
* support observability status without plans ([af8deaf](https://github.com/7K-Inari/inari-server/commit/af8deafa6d2b5cc283a84153493508d96b2b39f8))
* **verification:** harden QA admission, grant, and promotion findings ([1417031](https://github.com/7K-Inari/inari-server/commit/141703188fc754dbcb1b7a1c8a33e44f19b0121a))
* verify cached template manifest identity ([3906b70](https://github.com/7K-Inari/inari-server/commit/3906b705ed6067898d0dfb02db135b556875b55b))
* verify template cache against synced bytes ([13c087e](https://github.com/7K-Inari/inari-server/commit/13c087eafba70790d6e3b72037411b24eaf66158))


### Performance Improvements

* batch resource target list resolution ([d617641](https://github.com/7K-Inari/inari-server/commit/d6176418d873031429037a1a78a6cde34bc6ecc1))

## [4.0.0](https://github.com/7K-Inari/inari-server/compare/v3.0.0...v4.0.0) (2026-11-14)


### ⚠ BREAKING CHANGES

* **platformresources:** agents reporting legacy <Kind>.platform.inari.io kinds no longer fold into platform_resources rows; the CRDs themselves are removed from the hub in the release-bundle Phase 4 change.
* migrate to connect-go v2 ([#198](https://github.com/7K-Inari/inari-server/issues/198))

### Features

* **agent:** consume platform agent compat (range skew check, cluster API, install pinning) ([#108](https://github.com/7K-Inari/inari-server/issues/108)) ([40e9437](https://github.com/7K-Inari/inari-server/commit/40e943716ad5f340f355ee4fe52b8567a15854af))
* **agentgateway:** consume canonical extension contract ([#220](https://github.com/7K-Inari/inari-server/issues/220)) ([af0f258](https://github.com/7K-Inari/inari-server/commit/af0f258838e17a481fcd96475c7ea9d6e92f36c3))
* **agentgateway:** W3 envelope-encrypted user credential vault and redemption RPC ([#98](https://github.com/7K-Inari/inari-server/issues/98)) ([72e214d](https://github.com/7K-Inari/inari-server/commit/72e214d20354641610c96a19865c26893dd8e395))
* **authz:** project Keycloak team-group membership into the DB via OrgTeamSync ([#111](https://github.com/7K-Inari/inari-server/issues/111)) ([a56bb85](https://github.com/7K-Inari/inari-server/commit/a56bb85cf02b994e545ee7bd21278794bdd26f69))
* cache layer with optional Redis backend (PEP + tenant resolution) ([#87](https://github.com/7K-Inari/inari-server/issues/87)) ([ee3dd61](https://github.com/7K-Inari/inari-server/commit/ee3dd613fce072498ed6d5553f57b4c8afd1359a))
* **catalog:** server-side filtering, sorting, and pagination for browse API ([#85](https://github.com/7K-Inari/inari-server/issues/85)) ([3d59fcc](https://github.com/7K-Inari/inari-server/commit/3d59fcc49a2bbc35d9e429be7e0058829961c882))
* **chart:** add opt-in HA knobs (probes, PDB, anti-affinity, strategy, resources) ([#88](https://github.com/7K-Inari/inari-server/issues/88)) ([addc1d2](https://github.com/7K-Inari/inari-server/commit/addc1d289c1287f973b46165e44b586baee405c0))
* **clusterdex:** server-rendered Dex fan-out and provider-keycloak cutover (operator sunset Phases 2-3) ([#209](https://github.com/7K-Inari/inari-server/issues/209)) ([a99af41](https://github.com/7K-Inari/inari-server/commit/a99af418c11a836ace5963059b41516b742fe7f3))
* **clusterdex:** server-rendered Dex fan-out replacing the ClusterDex controller (M5W3) ([#208](https://github.com/7K-Inari/inari-server/issues/208)) ([1375b5d](https://github.com/7K-Inari/inari-server/commit/1375b5dbd0ea7505f67a24e5a391f7348ca724a8))
* **config:** INARI_ESO_SECRET_NAMESPACE for the agent handshake delivery ref ([#212](https://github.com/7K-Inari/inari-server/issues/212)) ([fc36dbf](https://github.com/7K-Inari/inari-server/commit/fc36dbf234c0e51f4969713a9639513d530dd559))
* **e2e:** run NATS JetStream as a 3-node cluster in the golden path ([#91](https://github.com/7K-Inari/inari-server/issues/91)) ([bce083d](https://github.com/7K-Inari/inari-server/commit/bce083d6ada1428a1dfd1d4904fc87703d910638))
* **featureflags:** optional external OpenFeature provider via OFREP (ADR-0016) ([#167](https://github.com/7K-Inari/inari-server/issues/167)) ([3ec017d](https://github.com/7K-Inari/inari-server/commit/3ec017df7178a5344be94114a66d674574cea9c5))
* **featureflags:** runtime kubectl-access kill switch (OpenFeature + DB provider) ([#165](https://github.com/7K-Inari/inari-server/issues/165)) ([3be7a3d](https://github.com/7K-Inari/inari-server/commit/3be7a3d20e3bf134572fa44095aa0e99dc9a3f52))
* **gitprovider:** W5 per-user git resolver model C (user OAuth attribution) ([#100](https://github.com/7K-Inari/inari-server/issues/100)) ([c7920d4](https://github.com/7K-Inari/inari-server/commit/c7920d4d5b644a1ab859a99f50e985488309144e))
* **kubeproxy:** kubectl gateway data plane + control-plane integrations ([#143](https://github.com/7K-Inari/inari-server/issues/143)) ([23d7a0c](https://github.com/7K-Inari/inari-server/commit/23d7a0c304ce72df67fc4a6b97a821f4e0d0fedf))
* **kubeproxy:** migrate to inari.tunnel.v2 multi-valued headers ([77ae303](https://github.com/7K-Inari/inari-server/commit/77ae303c1afbdcbef3de715221aa93c613dbb4d5))
* migrate to connect-go v2 ([#198](https://github.com/7K-Inari/inari-server/issues/198)) ([32d39a4](https://github.com/7K-Inari/inari-server/commit/32d39a459c2aa0012482136592346030eb41018a))
* multi-replica safety — DB leader leases for singleton loops, agent-gateway session fencing ([#90](https://github.com/7K-Inari/inari-server/issues/90)) ([da5f78e](https://github.com/7K-Inari/inari-server/commit/da5f78e9960bebf42a321bade52a53ce1f095fb7))
* multi-repo GitOps — repo registry, gitops-repo templates, first-class addons, git webhook ingress (Features A+B+C, M4) ([#200](https://github.com/7K-Inari/inari-server/issues/200)) ([7d55402](https://github.com/7K-Inari/inari-server/commit/7d55402fe3dd5d9924f012eb8c470c39a30e6518))
* NATS JetStream event bus — outbox relay + per-handler consumer groups (ADR-0014) ([#103](https://github.com/7K-Inari/inari-server/issues/103)) ([98c9618](https://github.com/7K-Inari/inari-server/commit/98c96187e8617f591b02aa2eb2a970e63a6df639))
* operator-sunset Phase 1 — source-descriptor render cutover, catalog addons, agent stream limit (M5W2) ([#207](https://github.com/7K-Inari/inari-server/issues/207)) ([c59e4de](https://github.com/7K-Inari/inari-server/commit/c59e4de5843e1b5d48549c46ba1bcdad0e07a980))
* **orchestrator:** instance update-spec, rollback, and undeploy endpoints ([#109](https://github.com/7K-Inari/inari-server/issues/109)) ([b55a2c2](https://github.com/7K-Inari/inari-server/commit/b55a2c27c81e4bd86fc15a1d5444c4d0f47f0abd))
* **platformresources:** render source descriptors instead of platform.inari.io CRs (Phase 1 cutover) ([#206](https://github.com/7K-Inari/inari-server/issues/206)) ([0b21c68](https://github.com/7K-Inari/inari-server/commit/0b21c68d26b05b373a1845d64c31b25bfcec3c5a))
* **release:** move the inari-server chart to inari-release-bundle; semver edge releases ([#105](https://github.com/7K-Inari/inari-server/issues/105)) ([82ed278](https://github.com/7K-Inari/inari-server/commit/82ed278ca9a2d3499ba37461e24cbec5bd201fae))
* **renderer:** source-agnostic render pipeline emitting ArgoCD Applications/ApplicationSets ([#201](https://github.com/7K-Inari/inari-server/issues/201)) ([8c53c82](https://github.com/7K-Inari/inari-server/commit/8c53c82d4590171fb01e0768d9f6a9f4b6777edf))
* **scaffold:** W6 template scope classification, user-git routing, fallback policy ([#101](https://github.com/7K-Inari/inari-server/issues/101)) ([88b6aab](https://github.com/7K-Inari/inari-server/commit/88b6aabb9caa0d799c6238e419e82098b989db5c))
* **tenancy:** RBAC Phase A server APIs — platform admins, capability projection, member search ([#110](https://github.com/7K-Inari/inari-server/issues/110)) ([726e9a7](https://github.com/7K-Inari/inari-server/commit/726e9a7c35162bbf02551b5711cf79cc8d8b3d3a))
* **tenancy:** role engine — customizable roles, FGA permission-relation swap (ADR-0013) ([#112](https://github.com/7K-Inari/inari-server/issues/112)) ([436ce1b](https://github.com/7K-Inari/inari-server/commit/436ce1b93fcfd069e83bee350842b9bcdab1332c))
* **usergit:** advertise only configured providers via Configured() API ([#102](https://github.com/7K-Inari/inari-server/issues/102)) ([3966223](https://github.com/7K-Inari/inari-server/commit/3966223641aa6c6d7efc27474e82392359e7a1d3))
* **usergit:** W4 per-user git connection core ([#99](https://github.com/7K-Inari/inari-server/issues/99)) ([d953148](https://github.com/7K-Inari/inari-server/commit/d953148684ee3f89bc8796bcc27d08113b0f71b4))
* Wave 2 extension auth model (OIDC pass-through & per-user credential refs) ([#97](https://github.com/7K-Inari/inari-server/issues/97)) ([7479297](https://github.com/7K-Inari/inari-server/commit/74792978d276ea3ccaebadf21def8b0d08b49d03))


### Bug Fixes

* **agentgateway:** merge Vault kv-v2 writes instead of replacing the document ([#171](https://github.com/7K-Inari/inari-server/issues/171)) ([e4c96f9](https://github.com/7K-Inari/inari-server/commit/e4c96f988be7fe071d0b6c1b842099691688ab7a))
* **ci:** pin server image builds to explicit server target and gate entrypoints ([#157](https://github.com/7K-Inari/inari-server/issues/157)) ([0af5125](https://github.com/7K-Inari/inari-server/commit/0af51251f0fb588d182a8af42fcdb7ad385a596e))
* **db:** serialize goose migrations across replicas with Postgres advisory lock ([#89](https://github.com/7K-Inari/inari-server/issues/89)) ([9c5974e](https://github.com/7K-Inari/inari-server/commit/9c5974ee61f0a61aab5cf860fc50e637c7098b8a))
* **kubeproxy:** dedupe Connection/Upgrade in spliced 101 head (qa) ([05d77e7](https://github.com/7K-Inari/inari-server/commit/05d77e78940dc7cf83f2738edb3103dfeeb48497))
* **kubeproxy:** drain hijacked bufio reader in upgrade splice (port-forward data loss) ([#162](https://github.com/7K-Inari/inari-server/issues/162)) ([f25926c](https://github.com/7K-Inari/inari-server/commit/f25926ce80db60ba06ae995194263e3c3fdc7e54))
* **kubeproxy:** keep heartbeat row on clean disconnect (stop access-info flapping) ([#152](https://github.com/7K-Inari/inari-server/issues/152)) ([bf74bea](https://github.com/7K-Inari/inari-server/commit/bf74bea30ce11acb6faef2c886ddc1a4ed7ba772))
* migrate cosign imports to v3 module path ([#176](https://github.com/7K-Inari/inari-server/issues/176)) ([ca83955](https://github.com/7K-Inari/inari-server/commit/ca83955705fdff2a904b471aa7905fc59a516771))
* **rbacmaterialize:** owner-qualify fallback tenant state repo ([#93](https://github.com/7K-Inari/inari-server/issues/93)) ([bdbb1c3](https://github.com/7K-Inari/inari-server/commit/bdbb1c3a9766f037fc2621beb0fc993e141918ca))
* **tenancy:** converge membership projection after team role change (B8) ([#125](https://github.com/7K-Inari/inari-server/issues/125)) ([48287f0](https://github.com/7K-Inari/inari-server/commit/48287f09b3827ae9366057cc58308ab1d955a9d2))
* **tenancy:** gate tenant deletion resume on the approval decision ([ecd73d0](https://github.com/7K-Inari/inari-server/commit/ecd73d0dd258e042763b56e036488b22364ff14a))
* **tenancy:** gate tenant deletion resume on the approval decision ([e2f38f9](https://github.com/7K-Inari/inari-server/commit/e2f38f97662eb1a7982f4e0646a68d3938bd3bc2))
* **tenancy:** list KC org members without team/role in ListOrgMembers ([#191](https://github.com/7K-Inari/inari-server/issues/191)) ([1103f1d](https://github.com/7K-Inari/inari-server/commit/1103f1da4aff5fb9c3f269994fd2940b1a814446))
* **tenancy:** resolve member subject by email when UUID lookup misses ([#104](https://github.com/7K-Inari/inari-server/issues/104)) ([06bf40a](https://github.com/7K-Inari/inari-server/commit/06bf40a63f140374b35857dbe17f23b32a2808da))
* **usergit:** drop bearer requirement on the OAuth callback ([#106](https://github.com/7K-Inari/inari-server/issues/106)) ([acb5ae7](https://github.com/7K-Inari/inari-server/commit/acb5ae7cb84aa42c0836a8e0f89e686125f3cab9))
* **usergit:** tenant-prefixed callback return URL + requested-scopes fallback ([#107](https://github.com/7K-Inari/inari-server/issues/107)) ([903cd7a](https://github.com/7K-Inari/inari-server/commit/903cd7aa101fc880127af7d9a2557a1f41acf509))


### Performance Improvements

* **e2e:** overlap NATS/OpenFGA/Vault/ESO installs with the Keycloak rollout wait ([#114](https://github.com/7K-Inari/inari-server/issues/114)) ([f096e85](https://github.com/7K-Inari/inari-server/commit/f096e85be8dba30d7d74571d52b030ef261e9758))


### Code Refactoring

* **platformresources:** remove the legacy platform.inari.io render path (operator sunset Phase 4) ([#210](https://github.com/7K-Inari/inari-server/issues/210)) ([282b7a5](https://github.com/7K-Inari/inari-server/commit/282b7a5c59effc73a1d92d5f5c7586c8f32d4149))

## [3.0.0](https://github.com/7K-Inari/inari-server/compare/v2.0.0...v3.0.0) (2026-09-24)


### ⚠ BREAKING CHANGES

* **extensionhost:** INARI_EXTENSION_GATEWAY_TOKEN and the x-inari-extension-token header are removed; extension backends must fetch a client_credentials token for their ext-<name> client and present it as a Bearer JWT.

### Features

* **extensionhost:** per-extension Keycloak identity for the extension-gateway tunnel ([#75](https://github.com/7K-Inari/inari-server/issues/75)) ([#79](https://github.com/7K-Inari/inari-server/issues/79)) ([c311686](https://github.com/7K-Inari/inari-server/commit/c311686eff26897625a0a3fe854252322ac98105))
* **extensionhost:** serve UI remote sibling assets (webpack chunks) ([#73](https://github.com/7K-Inari/inari-server/issues/73)) ([0f3e933](https://github.com/7K-Inari/inari-server/commit/0f3e93335c229c9f3edcd199a25b0807cffa4578))
* **extensionhost:** UI extension registry, remoteEntry serving, extension-gateway tunnel ([#71](https://github.com/7K-Inari/inari-server/issues/71)) ([101214a](https://github.com/7K-Inari/inari-server/commit/101214aac396cfe478a7081db6580d0ab98e7870))


### Bug Fixes

* **approvals:** authorize lifecycle decide/cancel after tenant-freeze FGA sweep ([#74](https://github.com/7K-Inari/inari-server/issues/74)) ([#78](https://github.com/7K-Inari/inari-server/issues/78)) ([5aeeb7d](https://github.com/7K-Inari/inari-server/commit/5aeeb7d8b403a6b2fd0d12a05d58bfaf972129c2))
* **export-openapi:** close REST surface drift via shared restsurface registry ([#83](https://github.com/7K-Inari/inari-server/issues/83)) ([02c1d00](https://github.com/7K-Inari/inari-server/commit/02c1d00a3107b453dfda7a5903a6595b0eedc510))
* **server:** platform resources reconciliation, deploy error surfacing, extension OCI assets, templates in image ([#81](https://github.com/7K-Inari/inari-server/issues/81)) ([40df092](https://github.com/7K-Inari/inari-server/commit/40df092fde06b696f353a70e599f167cb6c193a5))

## [2.0.0](https://github.com/7K-Inari/inari-server/compare/v1.8.0...v2.0.0) (2026-09-19)


### ⚠ BREAKING CHANGES

* **clusterregistry:** remove install-manifest endpoint; TZF installs agent via ArgoCD Application from OCI chart ([#69](https://github.com/7K-Inari/inari-server/issues/69))

### Features

* **clusterregistry:** remove install-manifest endpoint; TZF installs agent via ArgoCD Application from OCI chart ([#69](https://github.com/7K-Inari/inari-server/issues/69)) ([d0b67d3](https://github.com/7K-Inari/inari-server/commit/d0b67d33ba8bc7fd9386fe882f1e8f1859a40dd6))
* **secrets:** Vault Kubernetes auth for the registration exchange ([#70](https://github.com/7K-Inari/inari-server/issues/70)) ([5f5183f](https://github.com/7K-Inari/inari-server/commit/5f5183f94c6926a5edd8467ae72cca15ad937960))


### Bug Fixes

* catalog schema from RGD, org roles in /me/permissions, singular IdP compat routes ([#67](https://github.com/7K-Inari/inari-server/issues/67)) ([82ec1e2](https://github.com/7K-Inari/inari-server/commit/82ec1e2478517e53a822c9c212f39f66cbc6e6e8))

## [1.8.0](https://github.com/7K-Inari/inari-server/compare/v1.7.0...v1.8.0) (2026-09-14)


### Features

* bootstrap per-tenant platform resources (M7.W2) ([#51](https://github.com/7K-Inari/inari-server/issues/51)) ([91b5ca1](https://github.com/7K-Inari/inari-server/commit/91b5ca1a056a1652045eb52f2b7f437bba15fb55))
* **orchestrator:** hybrid multi-tenant GitHub App model (ADR-0010) ([#61](https://github.com/7K-Inari/inari-server/issues/61)) ([efe9f0a](https://github.com/7K-Inari/inari-server/commit/efe9f0a6b67184f717e957da456acab1be2f9aff))
* platform resources server skeleton (M7) ([#49](https://github.com/7K-Inari/inari-server/issues/49)) ([c744b87](https://github.com/7K-Inari/inari-server/commit/c744b87b317839c5110f850b49092dcd14c11534))
* **platformresources:** ops reconcile endpoint + tzf platform-manifest teardown (M7.W4) ([#54](https://github.com/7K-Inari/inari-server/issues/54)) ([3fe3011](https://github.com/7K-Inari/inari-server/commit/3fe3011e59b4eca27af68868424e1feb190d0fde))
* **platformresources:** route agent platform CRD status updates to platform_resources (M7.W3) ([#53](https://github.com/7K-Inari/inari-server/issues/53)) ([f466ffc](https://github.com/7K-Inari/inari-server/commit/f466ffc7a439ed46ba5e5fe631f62d5d9df90b9f))
* RBAC mapping materialization (Keycloak groups → tenant ClusterRoles), ESO SecretStore delivery, policy update + team rename ([#64](https://github.com/7K-Inari/inari-server/issues/64)) ([c488b3f](https://github.com/7K-Inari/inari-server/commit/c488b3fbc3b5db40b5a54f69594d44ee7b4caa4f))
* **scaffold:** M8 software templates — engine, OCI sources, approval gates, and hardening ([#56](https://github.com/7K-Inari/inari-server/issues/56)) ([f46856b](https://github.com/7K-Inari/inari-server/commit/f46856b6ccb8201e6009f49923b08cdbcb54b966))
* **scaffold:** M8 wave 1 foundation — scaffold run schema, types, and config knobs ([#55](https://github.com/7K-Inari/inari-server/issues/55)) ([1fa6f21](https://github.com/7K-Inari/inari-server/commit/1fa6f21196e53262723da2217cf1de08ed51ab27))
* **secretstores:** deliver stores to agents as typed contract commands ([#65](https://github.com/7K-Inari/inari-server/issues/65)) ([24ba96b](https://github.com/7K-Inari/inari-server/commit/24ba96bccccf247aea07395c7f5affea304ede7a))
* seed reserved platform pseudo-org for platform cluster registration ([#52](https://github.com/7K-Inari/inari-server/issues/52)) ([db767ec](https://github.com/7K-Inari/inari-server/commit/db767ec460935941e4fcb3c1f8451880d72ec7b0))
* **tenancy:** approval-gated tenant deletion/decommission (ADR-0006) ([#58](https://github.com/7K-Inari/inari-server/issues/58)) ([de4fc4f](https://github.com/7K-Inari/inari-server/commit/de4fc4f09384765f0104d8a2d2cf72b04e046c11))


### Bug Fixes

* **catalog:** accept ui-hints.yaml from pulled packages ([da12472](https://github.com/7K-Inari/inari-server/commit/da12472dfe682c3449c8d820c6db4bdb6783f1f2))
* **catalog:** accept ui-hints.yaml from pulled packages ([86475bd](https://github.com/7K-Inari/inari-server/commit/86475bd7ed260a37589c8b3727086b05187b4c94))
* **orchestrator:** GET git-config 422 — handler declared a missing path param ([#59](https://github.com/7K-Inari/inari-server/issues/59)) ([661570d](https://github.com/7K-Inari/inari-server/commit/661570d2f49c5067e1793f586ea9ca24849aaf1b))
* **policyservice:** parse rendered manifests as YAML in RenderCheck ([#66](https://github.com/7K-Inari/inari-server/issues/66)) ([f83052c](https://github.com/7K-Inari/inari-server/commit/f83052ca5b9efa6b901122f8ea1321139ead598c))
* valid OpenFGA object strings, outbox dead-lettering, idempotent tuple writes, audit log API ([#57](https://github.com/7K-Inari/inari-server/issues/57)) ([b4e1f82](https://github.com/7K-Inari/inari-server/commit/b4e1f8290c1bc626d77953f42e5f3088b046079a))

## [1.7.0](https://github.com/7K-Inari/inari-server/compare/v1.6.0...v1.7.0) (2026-09-11)


### Features

* **approvals:** add per-org approval policy config routes ([#44](https://github.com/7K-Inari/inari-server/issues/44)) ([858b0d8](https://github.com/7K-Inari/inari-server/commit/858b0d8dc32ac890f2c1832d831cdf0db2fe4c3f))
* **authz:** reconcile org team groups for IdP-brokered members ([#48](https://github.com/7K-Inari/inari-server/issues/48)) ([278fcaf](https://github.com/7K-Inari/inari-server/commit/278fcafe640e620f5b2126f4a66684b2909af138))
* **catalog:** tenant-scoped catalog visibility overlay routes ([#42](https://github.com/7K-Inari/inari-server/issues/42)) ([872bfb8](https://github.com/7K-Inari/inari-server/commit/872bfb80580e955e9fa1d96ecdb226ae3d96fbc5))
* **secretstores:** add ESO SecretStore registry ([#46](https://github.com/7K-Inari/inari-server/issues/46)) ([9e0c0f4](https://github.com/7K-Inari/inari-server/commit/9e0c0f436f91c7f96551c0fd5f5bb83a700ce66f))
* **tenancy:** add OIDC client/scope management and declarative RBAC mappings ([#45](https://github.com/7K-Inari/inari-server/issues/45)) ([1127b6b](https://github.com/7K-Inari/inari-server/commit/1127b6b944257ba2b0e8d7c2afdac7ff5db1bacd))
* **tenancy:** add OIDC IdP brokering for tenant organizations ([#47](https://github.com/7K-Inari/inari-server/issues/47)) ([baccd43](https://github.com/7K-Inari/inari-server/commit/baccd43766484b65a89d4a329c2cba6fbbda1f82))
* **tenancy:** tenant-scoped org profile, teams, members, and token management routes ([#43](https://github.com/7K-Inari/inari-server/issues/43)) ([5f3b45d](https://github.com/7K-Inari/inari-server/commit/5f3b45d00f1801c336181375082866266852fbee))


### Bug Fixes

* **ci:** make release.yml the sole release-please detector on push to main ([#40](https://github.com/7K-Inari/inari-server/issues/40)) ([137af3f](https://github.com/7K-Inari/inari-server/commit/137af3f7ebe3cf27ff2d33348d7d634bafe049b0))

## [1.6.0](https://github.com/7K-Inari/inari-server/compare/v1.5.0...v1.6.0) (2026-09-10)


### Features

* add caller-scoped GET /api/v1/approvals/inbox ([#39](https://github.com/7K-Inari/inari-server/issues/39)) ([45c3b7c](https://github.com/7K-Inari/inari-server/commit/45c3b7cdf9074b1b678e2c372e2c5e7d970b5e73))
* **agentgateway:** deliver per-cluster OIDC client secret via Vault + ESO ([#35](https://github.com/7K-Inari/inari-server/issues/35)) ([bc80ac2](https://github.com/7K-Inari/inari-server/commit/bc80ac28504e3b3bf503f833a0f4504a2f9f0322))
* **clusterregistry:** add DELETE cluster endpoint to cancel pending registrations ([#37](https://github.com/7K-Inari/inari-server/issues/37)) ([d5c7a79](https://github.com/7K-Inari/inari-server/commit/d5c7a79702b4eb6a1deebb3687be180c318574e7))


### Bug Fixes

* **catalog:** sync real package versions for platform apps from OCI registry ([#36](https://github.com/7K-Inari/inari-server/issues/36)) ([3a49832](https://github.com/7K-Inari/inari-server/commit/3a49832a75549b301bf4d3e9a4e6be2780f18cea))

## [1.5.0](https://github.com/7K-Inari/inari-server/compare/v1.4.1...v1.5.0) (2026-09-07)


### Features

* **charts:** dedicated agent-gateway hostname via route.agentHostnames ([#33](https://github.com/7K-Inari/inari-server/issues/33)) ([ffc9d13](https://github.com/7K-Inari/inari-server/commit/ffc9d134b5f82aa77a2f29dd8977cf8bbd045040))

## [1.4.1](https://github.com/7K-Inari/inari-server/compare/v1.4.0...v1.4.1) (2026-09-07)


### Bug Fixes

* agent install manifest drift + route ConnectRPC paths on the gateway chart ([#30](https://github.com/7K-Inari/inari-server/issues/30)) ([7cc505a](https://github.com/7K-Inari/inari-server/commit/7cc505a24d07c8887fd5c8e87d34b2d9b078ac37))

## [1.4.0](https://github.com/7K-Inari/inari-server/compare/v1.3.1...v1.4.0) (2026-09-03)


### Features

* **authz:** add platform-global type to OpenFGA model ([#25](https://github.com/7K-Inari/inari-server/issues/25)) ([830ab8b](https://github.com/7K-Inari/inari-server/commit/830ab8bfcdeb97a48c83d99fdd21781e37bd87f9))
* **authz:** platform permission surface, org_creator enforcement and group sync (M1.W2) ([#27](https://github.com/7K-Inari/inari-server/issues/27)) ([48c6c2a](https://github.com/7K-Inari/inari-server/commit/48c6c2a94eabf166f1709a9c74b0340d0dbce97f))

## [1.3.1](https://github.com/7K-Inari/inari-server/compare/v1.3.0...v1.3.1) (2026-08-30)


### Bug Fixes

* **ci:** publish chart to repo-scoped GHCR path and make package public ([#23](https://github.com/7K-Inari/inari-server/issues/23)) ([92ad228](https://github.com/7K-Inari/inari-server/commit/92ad2281f5062c00dca3ad9ff702c3465e7060e7))

## [1.3.0](https://github.com/7K-Inari/inari-server/compare/v1.2.0...v1.3.0) (2026-08-28)


### Features

* add inari-server helm chart ([#20](https://github.com/7K-Inari/inari-server/issues/20)) ([721d593](https://github.com/7K-Inari/inari-server/commit/721d59340945a6a0f068f78fc4e61be4f3352cbf))

## [1.2.0](https://github.com/7K-Inari/inari-server/compare/v1.1.0...v1.2.0) (2026-08-27)


### Features

* authenticate to Keycloak Admin REST via service account ([#18](https://github.com/7K-Inari/inari-server/issues/18)) ([b88f627](https://github.com/7K-Inari/inari-server/commit/b88f6276ab04b1ae57a478e9ee70e1172577d9e3))

## [1.1.0](https://github.com/7K-Inari/inari-server/compare/v1.0.0...v1.1.0) (2026-08-21)


### Features

* **ci:** golden-path e2e gate on kind ([3bc64ea](https://github.com/7K-Inari/inari-server/commit/3bc64ea91572e6a8272a42f3614a4ea016e0f9e9))
* cluster lifecycle states + Tenant Zone Factory (M3-W2) ([#10](https://github.com/7K-Inari/inari-server/issues/10)) ([dea4c00](https://github.com/7K-Inari/inari-server/commit/dea4c00d77b573fe25001450614e13e892b72032))
* **m3:** cloud accounts, approvals, notifications, policy service, impersonation ([#9](https://github.com/7K-Inari/inari-server/issues/9)) ([a6e0093](https://github.com/7K-Inari/inari-server/commit/a6e0093d8e537a37f0d65423c9cd1ff4c665a691))
* **m4:** extension host + fleet manager (WAVE 2) ([#12](https://github.com/7K-Inari/inari-server/issues/12)) ([81d36ea](https://github.com/7K-Inari/inari-server/commit/81d36ea54e974c837f51ff2ebbc05330373ae6e9))
* offline OpenAPI export of the full REST surface ([#11](https://github.com/7K-Inari/inari-server/issues/11)) ([10e644e](https://github.com/7K-Inari/inari-server/commit/10e644ef72214aee8925f80c112871aa11f3b8b7))
* **tenancy:** creator auto-membership and team membership API ([5e32fed](https://github.com/7K-Inari/inari-server/commit/5e32fedf36da86f9b8cfa9e336be0f7531a7d4b2))
* **tenancy:** creator auto-membership and team membership API ([5727368](https://github.com/7K-Inari/inari-server/commit/5727368f9d3cad23067c98aea2ca28aa7ef7b9b6))


### Bug Fixes

* agent client audience mapper + install-manifest alignment (M2.1) ([5968481](https://github.com/7K-Inari/inari-server/commit/5968481d7b94efd1012d5ea633aee7fb8809da44))
* **ci:** fetch helm chart dependencies before the golden-path e2e run ([522c3ce](https://github.com/7K-Inari/inari-server/commit/522c3ce46a6ffff26785bc279f07ae8848f400fa))
* **ci:** resolve agent Dockerfile path in e2e build; correct stale tuple-object assertion in tenancy integration test ([a22cbbf](https://github.com/7K-Inari/inari-server/commit/a22cbbf51ede3ec014c6206dfae0dca2b96564d3))
* **clusterregistry:** align rendered agent manifest with agent env contract and RBAC ([b544c9e](https://github.com/7K-Inari/inari-server/commit/b544c9e6673fed365b7856b7eefbaebd47bb68ea))
* **clusterregistry:** update NewHandler call in integration test for capabilities dependency ([f122b8c](https://github.com/7K-Inari/inari-server/commit/f122b8ce7ae2e7b58ee182db4c852db4623f50b4))
* golden-path runtime blockers + kind e2e gate ([179340c](https://github.com/7K-Inari/inari-server/commit/179340c80b41a4f49303f9861d723191759eda2b))
* **tenancy:** add inari-server audience mapper to cluster OIDC clients ([52b2533](https://github.com/7K-Inari/inari-server/commit/52b253310a6eaef77762da40c95ce1eba497474a))
* **tenancy:** make membership add/remove idempotent ([dca05bc](https://github.com/7K-Inari/inari-server/commit/dca05bc78304c9ae67177b3aab9a580bc76424e0))
* **tenancy:** serialize concurrent membership add/remove on the unique PK ([7eed6a7](https://github.com/7K-Inari/inari-server/commit/7eed6a7258fe5a215283fa1768954731d4e49614))
* unblock the golden path end-to-end ([8b0ea7d](https://github.com/7K-Inari/inari-server/commit/8b0ea7d2b06ce8db3a1a1627254bb8d92880f464))

## 1.0.0 (2026-08-15)


### Features

* **agentgateway,capabilities,authz:** Connect-RPC agent gateway, capability ingestion, cluster tuples ([7a6a7e4](https://github.com/7K-Inari/inari-server/commit/7a6a7e4b8d66f70c6a103dbc513176394ea9892b))
* **approvals:** per-item approval gating (auto/peer/platform-admin) with REST API; tenancy RoleOf ([02f263d](https://github.com/7K-Inari/inari-server/commit/02f263dfbfaaeb3c61366c7bb8b24087f59a9590))
* **audit:** append-only audit store and transactional outbox dispatcher ([147d1d8](https://github.com/7K-Inari/inari-server/commit/147d1d8cb31607d44a3ea1964a90a6aec8ebf636))
* **authn:** OIDC JWT validation middleware and coarse org-claim PEP ([39214d9](https://github.com/7K-Inari/inari-server/commit/39214d9cf5ee1a4036a6de0ca4a0f2cbbdd20d5d))
* **authz:** Authorizer interface, OpenFGA v1 model, outbox tuple writer ([4928ddc](https://github.com/7K-Inari/inari-server/commit/4928ddc7554d979f032b3c46bad3667457089053))
* **catalog,orchestrator,inventory,approvals:** M2 catalog service, deploy pipeline, resources inventory, approvals, upgrade flow ([bf60df2](https://github.com/7K-Inari/inari-server/commit/bf60df2d7f855a1156b1ca88ad295fe50724a8d1))
* **catalog:** CatalogItem model, OCI fixture sync, visibility, version pins, REST API ([4d905c6](https://github.com/7K-Inari/inari-server/commit/4d905c6e03b99d9626803d5e5e2d7084dadd8ac2))
* cluster registry, agent gateway, and release pipeline (M1 W2) ([1b91714](https://github.com/7K-Inari/inari-server/commit/1b91714ededf2f0442e9c631b9e7e1e0b4770ae0))
* **clusterregistry:** cluster records, one-time TTL'd tokens, approval and revocation ([eb3e90b](https://github.com/7K-Inari/inari-server/commit/eb3e90bb6e809a8f68934a8be5ef3bc83a503a36))
* **cmd:** wire cluster registry, capabilities, and agent gateway ([d9b0f02](https://github.com/7K-Inari/inari-server/commit/d9b0f020fa6110ff34f1be68517b84ba9d0e5361))
* **config,db:** cluster registry schema and agent gateway configuration ([d91205c](https://github.com/7K-Inari/inari-server/commit/d91205c424d706a0c91f4e5980d2833c01b7e919))
* **db,authz,types:** catalog/orchestrator schema, catalog+instance FGA types, M2 domain types ([6262baa](https://github.com/7K-Inari/inari-server/commit/6262baae9f3a9978dac03d8259f97125659f83ed))
* **db:** pgx pool, transactor, goose migrations for core schema (organizations, teams, users, memberships, audit_events, outbox) ([4dc8508](https://github.com/7K-Inari/inari-server/commit/4dc85081e913f54fb066a7743470d5961473742e))
* M0 control-plane foundations (tenancy, authn/authz, audit outbox) ([fc82725](https://github.com/7K-Inari/inari-server/commit/fc8272590b5d279be8accf2d40f76335122dac4d))
* **orchestrator,inventory:** deploy pipeline (git provider abstraction, render, argocd registration), resources inventory + gateway status-update hook ([2633e7d](https://github.com/7K-Inari/inari-server/commit/2633e7d25401ae656ac6cc40ec1a88bf9f4a0484))
* service skeleton with huma/chi, layered config, slog, health probes ([0189ae1](https://github.com/7K-Inari/inari-server/commit/0189ae1f02b31dd4166bb441493354857a3b4044))
* **tenancy:** Keycloak Organizations identity provider and tenant/team API ([14a101f](https://github.com/7K-Inari/inari-server/commit/14a101f8879fcd298b0b7946d5477e90c4bb0e75))
* **tenancy:** per-cluster Keycloak client provisioning and revocation ([dab8ade](https://github.com/7K-Inari/inari-server/commit/dab8adeae1abdd58ecf30951bbb69092a467e9e7))


### Bug Fixes

* **agentgateway,cmd:** apply incremental capability updates with advancing checksums; replace deprecated h2c with http.Protocols ([c577ff0](https://github.com/7K-Inari/inari-server/commit/c577ff032ae41d82eae6c838df80c75bf384355d))
* **approvals,orchestrator:** scope approval decisions to caller's org; guard decide race; enforce catalog visibility on deploy ([3ee5ae4](https://github.com/7K-Inari/inari-server/commit/3ee5ae4931fd31eb394ee18f9999c4b1560a2fd4))
* **ci:** detect release merge via manifest change only ([31728f7](https://github.com/7K-Inari/inari-server/commit/31728f72cae6a0f32532e67f962becc849b781a5))
* **ci:** errcheck on response bodies; self-approval check normalizes actor prefix; correct upgrade-flow schema assertion ([60ec559](https://github.com/7K-Inari/inari-server/commit/60ec5597a85b569f7591e489c8721eca3df087db))
* **ci:** goose statement markers for plpgsql function, latest golangci-lint for Go 1.26 ([641ce67](https://github.com/7K-Inari/inari-server/commit/641ce67db4f0e6150c049078e4742e8a33249bc2))
* **httpserver:** init nil SecuritySchemes map and enforce Bearer scheme ([690667f](https://github.com/7K-Inari/inari-server/commit/690667f511b766a6f431d3ebe34dbae63ab6d6a7))
* **orchestrator,catalog,inventory:** typed duplicate-instance and cluster errors, visibility replace semantics, batched badge/list queries, PR head name panic fix + github provider tests ([2e7445e](https://github.com/7K-Inari/inari-server/commit/2e7445e3155a03959b42778da8f729f7557affd2))
