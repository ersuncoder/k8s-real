pipeline {
    agent any

    environment {
        IMAGE_NAME = "ersun7/k8s-real-api"
        NAMESPACE   = "default"
    }

    stages {

        stage('Cleaning Workspace') {
            steps {
                cleanWs()
            }
        }

        stage('Checkout from Git') {
            steps {
                git branch: 'main',
                    url: 'https://github.com/ersuncoder/k8s-real.git'
            }
        }

        stage('Trivy File Scan') {
            steps {
                bat 'trivy fs . --severity HIGH,CRITICAL --output trivyfs.txt || exit 0'
                bat 'type trivyfs.txt'
            }
        }

        stage('Docker Image Build') {
            steps {
                script {
                    withDockerRegistry(credentialsId: 'docker', toolName: 'docker') {
                        bat 'docker system prune -f'
                        bat "docker build -t %IMAGE_NAME%:${BUILD_NUMBER} ./app"
                    }
                }
            }
        }

        stage('TRIVY Image Scan') {
            steps {
                bat "trivy image %IMAGE_NAME%:${BUILD_NUMBER} --severity HIGH,CRITICAL --output trivyimage.txt || exit 0"
                bat 'type trivyimage.txt'
            }
        }

        stage('Docker Image Pushing') {
            steps {
                script {
                    withDockerRegistry(credentialsId: 'docker', toolName: 'docker') {
                        bat "docker push %IMAGE_NAME%:${BUILD_NUMBER}"
                    }
                }
            }
        }

        stage('Deploy to Kubernetes') {
            steps {
                bat "kubectl apply -f k8s\\postgres\\postgres.yaml --validate=false"
bat "kubectl apply -f k8s\\api\\api.yaml --validate=false"
                bat "kubectl set image deployment/k8s-api api=%IMAGE_NAME%:${BUILD_NUMBER} -n %NAMESPACE% || exit 0"
                bat "kubectl rollout status deployment/k8s-api -n %NAMESPACE% --timeout=120s || exit 0"
            }
        }

        stage('Verify Deployment') {
            steps {
                bat 'kubectl get pods'
                bat 'kubectl get services'
                bat 'kubectl get hpa'
            }
        }
    }

    post {
        success {
            echo 'Pipeline muvaffaqiyatli yakunlandi!'
            echo 'Kubernetes ga deploy qilindi!'
        }
        failure {
            echo 'Xatolik yuz berdi. Loglarni tekshiring.'
        }
        always {
            echo 'Pipeline yakunlandi.'
        }
    }
}