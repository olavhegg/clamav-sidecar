// Azure Container App with ClamAV sidecar
param location string = resourceGroup().location
param envId string
param appImage string

resource containerApp 'Microsoft.App/containerApps@2023-08-01-preview' = {
  name: 'app-with-scanner'
  location: location
  properties: {
    managedEnvironmentId: envId
    configuration: {
      ingress: {
        external: true
        targetPort: 8000
      }
    }
    template: {
      containers: [
        {
          name: 'app'
          image: appImage
          resources: {
            cpu: json('0.5')
            memory: '1Gi'
          }
          env: [
            { name: 'CLAMD_HOST', value: 'localhost' }
            { name: 'CLAMD_PORT', value: '3310' }
          ]
        }
        {
          name: 'clamav'
          image: 'clamav/clamav:1.2'
          resources: {
            cpu: json('0.5')
            memory: '1Gi'
          }
        }
      ]
    }
  }
}
