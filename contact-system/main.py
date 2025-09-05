"""
Sistema de Contatos - Versão Produção DigitalOcean
Limite aumentado para 11.000 registros por importação
"""

from fastapi import FastAPI, File, UploadFile, HTTPException, Request, Query, Depends, Security, status
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy import create_engine, Column, String, Integer, Boolean, DateTime, Text, CHAR, VARCHAR, func, or_
from sqlalchemy.orm import sessionmaker, declarative_base, Session
from sqlalchemy.exc import SQLAlchemyError
from contextlib import contextmanager
from pydantic import BaseModel, validator, EmailStr
from passlib.context import CryptContext
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
import pandas as pd
import os
import re
from datetime import datetime
from typing import Optional, List, Dict, Any
import logging
import structlog
import secrets
import hashlib
import tempfile
from pathlib import Path
import bleach

# Configuração de logging estruturado
structlog.configure(
    processors=[
        structlog.stdlib.filter_by_level,
        structlog.stdlib.add_logger_name,
        structlog.stdlib.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.JSONRenderer()
    ],
    context_class=dict,
    logger_factory=structlog.stdlib.LoggerFactory(),
    cache_logger_on_first_use=True,
)

logger = structlog.get_logger()

# ============================================
# CONFIGURAÇÕES PRINCIPAIS
# ============================================
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./data/contatos.db")
UPLOAD_FOLDER = Path(os.getenv("UPLOAD_FOLDER", "./uploads"))
EXPORT_FOLDER = Path(os.getenv("EXPORT_FOLDER", "./exports"))
SECRET_KEY = os.getenv("SECRET_KEY", secrets.token_urlsafe(32))
MAX_UPLOAD_SIZE = int(os.getenv("MAX_UPLOAD_SIZE", "52428800"))  # 50MB
MAX_RECORDS_PER_IMPORT = 11000  # AUMENTADO PARA 11.000 REGISTROS

# Criar diretórios necessários
for folder in [UPLOAD_FOLDER, EXPORT_FOLDER, Path("./data"), Path("./logs"), Path("./templates")]:
    folder.mkdir(parents=True, exist_ok=True)

# Rate limiting
limiter = Limiter(key_func=get_remote_address)

# ============================================
# CONFIGURAÇÃO DO BANCO DE DADOS
# ============================================
engine = create_engine(
    DATABASE_URL, 
    echo=False,
    pool_size=20,
    max_overflow=30,
    pool_pre_ping=True,
    pool_recycle=3600
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

@contextmanager
def get_db_session():
    """Context manager para sessões do banco de dados"""
    session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()

def get_db():
    """Dependency para FastAPI"""
    with get_db_session() as session:
        yield session

# ============================================
# AUTENTICAÇÃO E SEGURANÇA
# ============================================
security = HTTPBearer()
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Token de autenticação - Em produção, use JWT com Redis
VALID_TOKENS = {SECRET_KEY: "admin"}

async def get_current_user(credentials: HTTPAuthorizationCredentials = Security(security)):
    """Validação de token de autenticação"""
    token = credentials.credentials
    if token not in VALID_TOKENS:
        logger.warning("tentativa_acesso_invalida", token=token[:10] + "...")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token inválido",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return VALID_TOKENS[token]

# ============================================
# MODELOS PYDANTIC
# ============================================
class ContatoBase(BaseModel):
    """Modelo base para validação de contatos"""
    nome_do_contato: Optional[str] = None
    primeiro_nome: Optional[str] = None
    razao_social: Optional[str] = None
    nome_da_empresa: Optional[str] = None
    telefone1: Optional[str] = None
    telefone2: Optional[str] = None
    telefone3: Optional[str] = None
    email1: Optional[EmailStr] = None
    email2: Optional[EmailStr] = None
    cidade: Optional[str] = None
    endereco: Optional[str] = None
    estado: Optional[str] = None
    cep: Optional[str] = None
    cnpj_ou_cpf: Optional[str] = None

    @validator('nome_do_contato', 'primeiro_nome', 'razao_social', 'nome_da_empresa', 'cidade')
    def validate_text_fields(cls, v):
        if v:
            if len(v) > 255:
                raise ValueError('Texto muito longo (máximo 255 caracteres)')
            v = bleach.clean(v, tags=[], attributes={}, strip=True)
        return v

    @validator('telefone1', 'telefone2', 'telefone3')
    def validate_phone(cls, v):
        if v:
            # Remove caracteres não numéricos
            v = re.sub(r'\D', '', v)
            if len(v) == 10:  # Adiciona 9º dígito se necessário
                v = v[:2] + '9' + v[2:]
            if len(v) != 11:
                return None  # Ignora telefones inválidos
        return v

    @validator('estado')
    def validate_state(cls, v):
        if v:
            v = v.upper()
            if not re.match(r'^[A-Z]{2}$', v):
                return None
        return v

    @validator('cep')
    def validate_cep(cls, v):
        if v:
            v = re.sub(r'\D', '', v)
            if len(v) != 8:
                return None
        return v

# ============================================
# MODELO DO BANCO DE DADOS
# ============================================
class Contato(Base):
    """Modelo de contato no banco de dados"""
    __tablename__ = "contatos"
    
    id = Column(Integer, primary_key=True, autoincrement=True, index=True)
    nome_do_contato = Column(VARCHAR(255), index=True)
    primeiro_nome = Column(VARCHAR(100))
    razao_social = Column(VARCHAR(255), index=True)
    nome_da_empresa = Column(VARCHAR(255))
    telefone1 = Column(CHAR(11), index=True)
    telefone2 = Column(CHAR(11))
    telefone3 = Column(CHAR(11))
    email1 = Column(VARCHAR(320), index=True)
    email2 = Column(VARCHAR(320))
    cidade = Column(VARCHAR(100), index=True)
    endereco = Column(Text)
    estado = Column(CHAR(2), index=True)
    cep = Column(CHAR(8), index=True)
    cnpj_ou_cpf = Column(VARCHAR(14), index=True)
    created_at = Column(DateTime, default=func.now(), index=True)
    updated_at = Column(DateTime, default=func.now(), onupdate=func.now())
    ativo = Column(Boolean, default=True, index=True)
    
    def to_dict(self):
        """Converte o objeto para dicionário"""
        return {
            'id': self.id,
            'nome_do_contato': self.nome_do_contato,
            'primeiro_nome': self.primeiro_nome,
            'razao_social': self.razao_social,
            'nome_da_empresa': self.nome_da_empresa,
            'telefone1': self.telefone1,
            'telefone2': self.telefone2,
            'telefone3': self.telefone3,
            'email1': self.email1,
            'email2': self.email2,
            'cidade': self.cidade,
            'endereco': self.endereco,
            'estado': self.estado,
            'cep': self.cep,
            'cnpj_ou_cpf': self.cnpj_ou_cpf,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
            'ativo': self.ativo
        }

# Criar tabelas
Base.metadata.create_all(bind=engine)

# ============================================
# PROCESSADOR DE PLANILHAS
# ============================================
class ProcessadorPlanilha:
    """Processador inteligente de planilhas CSV/Excel"""
    
    MAPEAMENTO_CAMPOS = {
        'nome': ['nome', 'nome do contato', 'nome_do_contato', 'name', 'cliente', 'contato', 'pessoa'],
        'empresa': ['razao social', 'razão social', 'razao_social', 'empresa', 'company', 'nome da empresa', 'companhia'],
        'telefone': ['telefone', 'phone', 'tel', 'celular', 'fone', 'whatsapp', 'numero', 'telefone1'],
        'email': ['email', 'e-mail', 'mail', 'correio', 'email1'],
        'cidade': ['cidade', 'city', 'municipio', 'localidade'],
        'endereco': ['endereco', 'endereço', 'address', 'rua', 'logradouro'],
        'estado': ['estado', 'state', 'uf'],
        'cep': ['cep', 'codigo postal', 'postal code', 'zip'],
        'documento': ['cpf', 'cnpj', 'documento', 'doc', 'registro', 'cnpj_ou_cpf']
    }
    
    def processar_csv(self, arquivo_path: Path, max_registros: int = MAX_RECORDS_PER_IMPORT):
        """
        Processa arquivo CSV com limite de 11.000 registros
        """
        logger.info("processando_csv", arquivo=str(arquivo_path), limite=max_registros)
        
        try:
            # Detectar encoding
            encodings = ['utf-8', 'latin-1', 'iso-8859-1']
            df = None
            
            for encoding in encodings:
                try:
                    df = pd.read_csv(arquivo_path, encoding=encoding, nrows=max_registros)
                    logger.info("encoding_detectado", encoding=encoding)
                    break
                except:
                    continue
            
            if df is None:
                raise ValueError("Não foi possível ler o arquivo CSV")
            
            return self._processar_dataframe(df)
            
        except Exception as e:
            logger.error("erro_processar_csv", erro=str(e))
            raise
    
    def processar_excel(self, arquivo_path: Path, max_registros: int = MAX_RECORDS_PER_IMPORT):
        """
        Processa arquivo Excel com limite de 11.000 registros
        """
        logger.info("processando_excel", arquivo=str(arquivo_path), limite=max_registros)
        
        try:
            df = pd.read_excel(arquivo_path, nrows=max_registros)
            return self._processar_dataframe(df)
        except Exception as e:
            logger.error("erro_processar_excel", erro=str(e))
            raise
    
    def _processar_dataframe(self, df: pd.DataFrame):
        """Processa DataFrame e extrai contatos"""
        if df.empty:
            return []
        
        # Limpar nomes de colunas
        df.columns = [str(col).strip().lower() for col in df.columns]
        
        contatos = []
        erros = []
        
        for idx, row in df.iterrows():
            try:
                contato = self._processar_linha(row)
                if contato and (contato.get('nome_do_contato') or contato.get('razao_social')):
                    contatos.append(contato)
            except Exception as e:
                erros.append(f"Linha {idx+2}: {str(e)}")
                if len(erros) > 100:  # Limitar erros reportados
                    break
        
        logger.info("processamento_concluido", 
                   total_linhas=len(df),
                   contatos_validos=len(contatos),
                   erros=len(erros))
        
        return contatos, erros
    
    def _processar_linha(self, row):
        """Processa uma linha do DataFrame"""
        contato = {}
        
        # Buscar nome
        for col in row.index:
            if any(campo in col for campo in self.MAPEAMENTO_CAMPOS['nome']):
                valor = str(row[col]).strip() if pd.notna(row[col]) else None
                if valor and valor.lower() not in ['nan', 'none', 'null']:
                    contato['nome_do_contato'] = valor[:255]
                    contato['primeiro_nome'] = valor.split()[0][:100] if ' ' in valor else valor[:100]
                    break
        
        # Buscar empresa
        for col in row.index:
            if any(campo in col for campo in self.MAPEAMENTO_CAMPOS['empresa']):
                valor = str(row[col]).strip() if pd.notna(row[col]) else None
                if valor and valor.lower() not in ['nan', 'none', 'null']:
                    contato['razao_social'] = valor[:255]
                    contato['nome_da_empresa'] = valor[:255]
                    break
        
        # Buscar telefones
        telefones_encontrados = []
        for col in row.index:
            if any(campo in col for campo in self.MAPEAMENTO_CAMPOS['telefone']):
                valor = str(row[col]) if pd.notna(row[col]) else None
                if valor:
                    tel_limpo = re.sub(r'\D', '', valor)
                    if len(tel_limpo) == 10:
                        tel_limpo = tel_limpo[:2] + '9' + tel_limpo[2:]
                    if len(tel_limpo) == 11:
                        telefones_encontrados.append(tel_limpo)
        
        for i, tel in enumerate(telefones_encontrados[:3], 1):
            contato[f'telefone{i}'] = tel
        
        # Buscar emails
        emails_encontrados = []
        for col in row.index:
            if any(campo in col for campo in self.MAPEAMENTO_CAMPOS['email']):
                valor = str(row[col]).strip() if pd.notna(row[col]) else None
                if valor and '@' in valor:
                    emails_encontrados.append(valor[:320])
        
        for i, email in enumerate(emails_encontrados[:2], 1):
            contato[f'email{i}'] = email
        
        # Buscar cidade
        for col in row.index:
            if any(campo in col for campo in self.MAPEAMENTO_CAMPOS['cidade']):
                valor = str(row[col]).strip() if pd.notna(row[col]) else None
                if valor and valor.lower() not in ['nan', 'none', 'null']:
                    contato['cidade'] = valor[:100]
                    break
        
        # Buscar estado
        for col in row.index:
            if any(campo in col for campo in self.MAPEAMENTO_CAMPOS['estado']):
                valor = str(row[col]).strip() if pd.notna(row[col]) else None
                if valor:
                    estado = valor.upper()[:2]
                    if re.match(r'^[A-Z]{2}$', estado):
                        contato['estado'] = estado
                    break
        
        # Buscar CEP
        for col in row.index:
            if any(campo in col for campo in self.MAPEAMENTO_CAMPOS['cep']):
                valor = str(row[col]) if pd.notna(row[col]) else None
                if valor:
                    cep = re.sub(r'\D', '', valor)
                    if len(cep) == 8:
                        contato['cep'] = cep
                    break
        
        # Buscar documento
        for col in row.index:
            if any(campo in col for campo in self.MAPEAMENTO_CAMPOS['documento']):
                valor = str(row[col]) if pd.notna(row[col]) else None
                if valor:
                    doc = re.sub(r'\D', '', valor)
                    if len(doc) in [11, 14]:
                        contato['cnpj_ou_cpf'] = doc
                    break
        
        return contato

# ============================================
# INICIALIZAÇÃO DO FASTAPI
# ============================================
app = FastAPI(
    title="Sistema de Contatos",
    description="Sistema seguro de gerenciamento de contatos - v2.0.1",
    version="2.0.1",
    docs_url="/docs",
    redoc_url="/redoc"
)

# Configurar middlewares
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configurar rate limiting
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Instanciar processador
processador = ProcessadorPlanilha()

# ============================================
# ROTAS DA API
# ============================================

@app.get("/")
async def root():
    """Página inicial - retorna o HTML da interface"""
    try:
        with open("templates/index.html", "r", encoding="utf-8") as f:
            return HTMLResponse(content=f.read())
    except FileNotFoundError:
        return HTMLResponse("""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Sistema de Contatos</title>
        </head>
        <body>
            <h1>Sistema de Contatos v2.0.1</h1>
            <p>Interface não configurada. Acesse <a href="/docs">/docs</a> para a documentação da API.</p>
        </body>
        </html>
        """)

@app.get("/health")
async def health_check():
    """Verificação de saúde do sistema"""
    try:
        with get_db_session() as db:
            db.execute("SELECT 1")
        
        return {
            "status": "healthy",
            "timestamp": datetime.now().isoformat(),
            "version": "2.0.1",
            "database": "connected",
            "max_import_size": MAX_RECORDS_PER_IMPORT
        }
    except Exception as e:
        logger.error("health_check_failed", erro=str(e))
        return JSONResponse(
            status_code=503,
            content={
                "status": "unhealthy",
                "error": str(e),
                "timestamp": datetime.now().isoformat()
            }
        )

@app.get("/api/contatos")
@limiter.limit("60/minute")
async def listar_contatos(
    request: Request,
    nome: Optional[str] = Query(None, description="Filtrar por nome"),
    empresa: Optional[str] = Query(None, description="Filtrar por empresa"),
    cidade: Optional[str] = Query(None, description="Filtrar por cidade"),
    estado: Optional[str] = Query(None, description="Filtrar por estado (sigla)"),
    telefone: Optional[str] = Query(None, description="Filtrar por telefone"),
    email: Optional[str] = Query(None, description="Filtrar por email"),
    limit: Optional[int] = Query(1000, le=5000, description="Limite de resultados"),
    db: Session = Depends(get_db),
    current_user: str = Depends(get_current_user)
):
    """Lista contatos com filtros opcionais"""
    try:
        query = db.query(Contato).filter(Contato.ativo == True)
        
        if nome:
            query = query.filter(Contato.nome_do_contato.ilike(f"%{nome}%"))
        if empresa:
            query = query.filter(Contato.razao_social.ilike(f"%{empresa}%"))
        if cidade:
            query = query.filter(Contato.cidade.ilike(f"%{cidade}%"))
        if estado:
            query = query.filter(Contato.estado == estado.upper())
        if telefone:
            tel_limpo = re.sub(r'\D', '', telefone)
            query = query.filter(or_(
                Contato.telefone1.like(f"%{tel_limpo}%"),
                Contato.telefone2.like(f"%{tel_limpo}%"),
                Contato.telefone3.like(f"%{tel_limpo}%")
            ))
        if email:
            query = query.filter(or_(
                Contato.email1.ilike(f"%{email}%"),
                Contato.email2.ilike(f"%{email}%")
            ))
        
        contatos = query.limit(limit).all()
        
        return {
            "contatos": [contato.to_dict() for contato in contatos],
            "total": len(contatos),
            "filtros_aplicados": {
                "nome": nome,
                "empresa": empresa,
                "cidade": cidade,
                "estado": estado,
                "telefone": telefone,
                "email": email
            }
        }
    except Exception as e:
        logger.error("erro_listar_contatos", erro=str(e))
        raise HTTPException(500, f"Erro ao listar contatos: {str(e)}")

@app.post("/api/upload")
@limiter.limit("10/minute")
async def upload_arquivo(
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: str = Depends(get_current_user)
):
    """
    Upload e importação de arquivo CSV/Excel
    Limite: 11.000 registros por arquivo
    """
    try:
        # Validações
        if not file.filename:
            raise HTTPException(400, "Nome do arquivo é obrigatório")
        
        ext = Path(file.filename).suffix.lower()
        if ext not in ['.csv', '.xlsx', '.xls']:
            raise HTTPException(400, "Apenas arquivos CSV ou Excel são permitidos")
        
        # Verificar tamanho
        contents = await file.read()
        if len(contents) > MAX_UPLOAD_SIZE:
            raise HTTPException(400, f"Arquivo muito grande (máximo {MAX_UPLOAD_SIZE/1024/1024:.1f}MB)")
        
        # Salvar arquivo temporário
        with tempfile.NamedTemporaryFile(delete=False, suffix=ext) as tmp_file:
            tmp_file.write(contents)
            tmp_path = Path(tmp_file.name)
        
        try:
            # Processar arquivo com limite de 11.000 registros
            if ext == '.csv':
                contatos, erros = processador.processar_csv(tmp_path, MAX_RECORDS_PER_IMPORT)
            else:
                contatos, erros = processador.processar_excel(tmp_path, MAX_RECORDS_PER_IMPORT)
            
            # Salvar no banco
            contatos_criados = 0
            for contato_data in contatos:
                try:
                    # Validar com Pydantic
                    contato_validado = ContatoBase(**contato_data)
                    
                    # Criar objeto do banco
                    contato = Contato(**contato_validado.dict(exclude_none=True))
                    db.add(contato)
                    contatos_criados += 1
                    
                    # Commit a cada 100 registros
                    if contatos_criados % 100 == 0:
                        db.commit()
                        logger.info("batch_commit", registros=contatos_criados)
                        
                except Exception as e:
                    logger.warning("erro_salvar_contato", erro=str(e))
                    erros.append(str(e))
            
            # Commit final
            db.commit()
            
            logger.info("upload_concluido", 
                       arquivo=file.filename,
                       contatos_criados=contatos_criados,
                       erros=len(erros))
            
            resultado = {
                "message": "Arquivo processado com sucesso",
                "arquivo": file.filename,
                "resultado": {
                    "sucesso": contatos_criados,
                    "total_processados": len(contatos),
                    "erros": erros[:10] if erros else [],  # Limitar erros retornados
                    "limite_maximo": MAX_RECORDS_PER_IMPORT
                }
            }
            
            if len(contatos) >= MAX_RECORDS_PER_IMPORT:
                resultado["aviso"] = f"Limite de {MAX_RECORDS_PER_IMPORT} registros atingido. Registros adicionais foram ignorados."
            
            return resultado
            
        finally:
            # Limpar arquivo temporário
            if tmp_path.exists():
                tmp_path.unlink()
                
    except HTTPException:
        raise
    except Exception as e:
        logger.error("erro_upload", arquivo=file.filename, erro=str(e))
        raise HTTPException(500, f"Erro no upload: {str(e)}")

@app.post("/api/contatos")
@limiter.limit("30/minute")
async def criar_contato(
    request: Request,
    contato_data: ContatoBase,
    db: Session = Depends(get_db),
    current_user: str = Depends(get_current_user)
):
    """Criar novo contato"""
    try:
        contato = Contato(**contato_data.dict(exclude_none=True))
        db.add(contato)
        db.commit()
        db.refresh(contato)
        
        logger.info("contato_criado", id=contato.id, nome=contato.nome_do_contato)
        
        return {
            "message": "Contato criado com sucesso",
            "contato": contato.to_dict()
        }
    except Exception as e:
        logger.error("erro_criar_contato", erro=str(e))
        raise HTTPException(500, f"Erro ao criar contato: {str(e)}")

@app.get("/api/contatos/{contato_id}")
@limiter.limit("100/minute")
async def obter_contato(
    contato_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: str = Depends(get_current_user)
):
    """Obter contato por ID"""
    contato = db.query(Contato).filter(
        Contato.id == contato_id,
        Contato.ativo == True
    ).first()
    
    if not contato:
        raise HTTPException(404, "Contato não encontrado")
    
    return contato.to_dict()

@app.put("/api/contatos/{contato_id}")
@limiter.limit("30/minute")
async def atualizar_contato(
    contato_id: int,
    request: Request,
    contato_data: ContatoBase,
    db: Session = Depends(get_db),
    current_user: str = Depends(get_current_user)
):
    """Atualizar contato existente"""
    try:
        contato = db.query(Contato).filter(
            Contato.id == contato_id,
            Contato.ativo == True
        ).first()
        
        if not contato:
            raise HTTPException(404, "Contato não encontrado")
        
        # Atualizar campos
        for campo, valor in contato_data.dict(exclude_none=True).items():
            setattr(contato, campo, valor)
        
        contato.updated_at = datetime.now()
        db.commit()
        db.refresh(contato)
        
        logger.info("contato_atualizado", id=contato.id)
        
        return {
            "message": "Contato atualizado com sucesso",
            "contato": contato.to_dict()
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error("erro_atualizar_contato", contato_id=contato_id, erro=str(e))
        raise HTTPException(500, f"Erro ao atualizar contato: {str(e)}")

@app.delete("/api/contatos/{contato_id}")
@limiter.limit("20/minute")
async def deletar_contato(
    contato_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: str = Depends(get_current_user)
):
    """Deletar contato (soft delete)"""
    try:
        contato = db.query(Contato).filter(
            Contato.id == contato_id,
            Contato.ativo == True
        ).first()
        
        if not contato:
            raise HTTPException(404, "Contato não encontrado")
        
        # Soft delete
        contato.ativo = False
        contato.updated_at = datetime.now()
        db.commit()
        
        logger.info("contato_deletado", id=contato.id)
        
        return {"message": "Contato deletado com sucesso"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error("erro_deletar_contato", contato_id=contato_id, erro=str(e))
        raise HTTPException(500, f"Erro ao deletar contato: {str(e)}")

@app.get("/api/export/csv")
@limiter.limit("10/minute")
async def export_csv(
    request: Request,
    nome: Optional[str] = Query(None),
    empresa: Optional[str] = Query(None),
    cidade: Optional[str] = Query(None),
    estado: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    current_user: str = Depends(get_current_user)
):
    """Exportar contatos para CSV"""
    try:
        query = db.query(Contato).filter(Contato.ativo == True)
        
        # Aplicar filtros se fornecidos
        if nome:
            query = query.filter(Contato.nome_do_contato.ilike(f"%{nome}%"))
        if empresa:
            query = query.filter(Contato.razao_social.ilike(f"%{empresa}%"))
        if cidade:
            query = query.filter(Contato.cidade.ilike(f"%{cidade}%"))
        if estado:
            query = query.filter(Contato.estado == estado.upper())
        
        # Limitar a 11.000 registros para export também
        contatos = query.limit(MAX_RECORDS_PER_IMPORT).all()
        
        if not contatos:
            raise HTTPException(404, "Nenhum contato encontrado")
        
        # Criar DataFrame
        dados_export = []
        for contato in contatos:
            dados_export.append({
                'ID': contato.id,
                'Nome': contato.nome_do_contato,
                'Primeiro_Nome': contato.primeiro_nome,
                'Empresa': contato.razao_social,
                'Telefone1': contato.telefone1,
                'Telefone2': contato.telefone2,
                'Telefone3': contato.telefone3,
                'Email1': contato.email1,
                'Email2': contato.email2,
                'Cidade': contato.cidade,
                'Estado': contato.estado,
                'CEP': contato.cep,
                'CPF_CNPJ': contato.cnpj_ou_cpf,
                'Endereco': contato.endereco,
                'Data_Cadastro': contato.created_at
            })
        
        df = pd.DataFrame(dados_export)
        
        # Salvar CSV
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"contatos_export_{timestamp}.csv"
        filepath = EXPORT_FOLDER / filename
        
        df.to_csv(filepath, index=False, encoding='utf-8')
        
        logger.info("export_realizado", arquivo=filename, total=len(contatos))
        
        return FileResponse(
            path=filepath,
            filename=filename,
            media_type='text/csv'
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error("erro_export_csv", erro=str(e))
        raise HTTPException(500, f"Erro no export: {str(e)}")

@app.get("/api/estatisticas")
@limiter.limit("30/minute")
async def obter_estatisticas(
    request: Request,
    db: Session = Depends(get_db),
    current_user: str = Depends(get_current_user)
):
    """Obter estatísticas do sistema"""
    try:
        # Estatísticas básicas
        total = db.query(func.count(Contato.id)).filter(Contato.ativo == True).scalar()
        
        com_telefone = db.query(func.count(Contato.id)).filter(
            Contato.ativo == True,
            Contato.telefone1.isnot(None)
        ).scalar()
        
        com_email = db.query(func.count(Contato.id)).filter(
            Contato.ativo == True,
            Contato.email1.isnot(None)
        ).scalar()
        
        empresas = db.query(func.count(Contato.id)).filter(
            Contato.ativo == True,
            Contato.razao_social.isnot(None)
        ).scalar()
        
        # Distribuição por estado (top 10)
        por_estado = dict(db.query(
            Contato.estado, 
            func.count(Contato.id)
        ).filter(
            Contato.ativo == True,
            Contato.estado.isnot(None)
        ).group_by(Contato.estado).limit(10).all())
        
        # Últimas importações
        ultimos = db.query(Contato).filter(
            Contato.ativo == True
        ).order_by(Contato.created_at.desc()).limit(5).all()
        
        return {
            "estatisticas": {
                "total_contatos": total,
                "com_telefone": com_telefone,
                "com_email": com_email,
                "empresas": empresas,
                "por_estado": por_estado,
                "limite_importacao": MAX_RECORDS_PER_IMPORT
            },
            "ultimos_cadastros": [c.to_dict() for c in ultimos],
            "timestamp": datetime.now().isoformat()
        }
        
    except Exception as e:
        logger.error("erro_estatisticas", erro=str(e))
        raise HTTPException(500, f"Erro ao obter estatísticas: {str(e)}")

@app.post("/api/contatos/batch")
@limiter.limit("5/minute")
async def criar_contatos_batch(
    request: Request,
    contatos_data: List[ContatoBase],
    db: Session = Depends(get_db),
    current_user: str = Depends(get_current_user)
):
    """
    Criar múltiplos contatos de uma vez
    Limite: 11.000 contatos por requisição
    """
    try:
        if len(contatos_data) > MAX_RECORDS_PER_IMPORT:
            raise HTTPException(
                400, 
                f"Limite excedido. Máximo {MAX_RECORDS_PER_IMPORT} contatos por vez"
            )
        
        contatos_criados = []
        erros = []
        
        for idx, contato_data in enumerate(contatos_data):
            try:
                contato = Contato(**contato_data.dict(exclude_none=True))
                db.add(contato)
                contatos_criados.append(contato)
                
                # Commit a cada 100 registros
                if len(contatos_criados) % 100 == 0:
                    db.commit()
                    
            except Exception as e:
                erros.append(f"Contato {idx}: {str(e)}")
        
        # Commit final
        db.commit()
        
        logger.info("batch_create", criados=len(contatos_criados), erros=len(erros))
        
        return {
            "message": f"{len(contatos_criados)} contatos criados",
            "sucesso": len(contatos_criados),
            "erros": erros[:100]  # Limitar erros retornados
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error("erro_batch_create", erro=str(e))
        raise HTTPException(500, f"Erro ao criar contatos: {str(e)}")

@app.delete("/api/contatos/batch")
@limiter.limit("5/minute")
async def deletar_contatos_batch(
    request: Request,
    ids: List[int] = Query(..., description="Lista de IDs para deletar"),
    db: Session = Depends(get_db),
    current_user: str = Depends(get_current_user)
):
    """Deletar múltiplos contatos de uma vez"""
    try:
        if len(ids) > 1000:
            raise HTTPException(400, "Limite de 1000 contatos por vez")
        
        # Soft delete em batch
        result = db.query(Contato).filter(
            Contato.id.in_(ids),
            Contato.ativo == True
        ).update(
            {Contato.ativo: False, Contato.updated_at: datetime.now()},
            synchronize_session=False
        )
        
        db.commit()
        
        logger.info("batch_delete", total=result)
        
        return {
            "message": f"{result} contatos deletados",
            "deletados": result
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error("erro_batch_delete", erro=str(e))
        raise HTTPException(500, f"Erro ao deletar contatos: {str(e)}")

@app.get("/api/relatorios/resumo")
@limiter.limit("10/minute")
async def relatorio_resumo(
    request: Request,
    db: Session = Depends(get_db),
    current_user: str = Depends(get_current_user)
):
    """Gera relatório resumido do sistema"""
    try:
        # Total geral
        total = db.query(func.count(Contato.id)).filter(Contato.ativo == True).scalar()
        
        # Análise de completude
        completos = db.query(func.count(Contato.id)).filter(
            Contato.ativo == True,
            Contato.nome_do_contato.isnot(None),
            Contato.telefone1.isnot(None),
            Contato.email1.isnot(None),
            Contato.cidade.isnot(None)
        ).scalar()
        
        # Top cidades
        top_cidades = db.query(
            Contato.cidade,
            func.count(Contato.id).label('total')
        ).filter(
            Contato.ativo == True,
            Contato.cidade.isnot(None)
        ).group_by(Contato.cidade).order_by(func.count(Contato.id).desc()).limit(10).all()
        
        # Cadastros por mês (últimos 6 meses)
        from sqlalchemy import extract
        seis_meses_atras = datetime.now() - pd.DateOffset(months=6)
        
        cadastros_por_mes = db.query(
            extract('month', Contato.created_at).label('mes'),
            extract('year', Contato.created_at).label('ano'),
            func.count(Contato.id).label('total')
        ).filter(
            Contato.ativo == True,
            Contato.created_at >= seis_meses_atras
        ).group_by(
            extract('year', Contato.created_at),
            extract('month', Contato.created_at)
        ).all()
        
        return {
            "resumo": {
                "total_contatos": total,
                "contatos_completos": completos,
                "percentual_completo": round((completos/total*100) if total > 0 else 0, 2),
                "limite_sistema": MAX_RECORDS_PER_IMPORT
            },
            "top_cidades": [{"cidade": c[0], "total": c[1]} for c in top_cidades],
            "evolucao_mensal": [
                {"mes": f"{c[1]}/{c[0]}", "total": c[2]} 
                for c in cadastros_por_mes
            ]
        }
        
    except Exception as e:
        logger.error("erro_relatorio", erro=str(e))
        raise HTTPException(500, f"Erro ao gerar relatório: {str(e)}")

@app.get("/api/info")
async def info_sistema():
    """Informações públicas do sistema"""
    return {
        "nome": "Sistema de Contatos",
        "versao": "2.0.1",
        "limite_importacao": MAX_RECORDS_PER_IMPORT,
        "formatos_aceitos": ["CSV", "XLSX", "XLS"],
        "tamanho_maximo_arquivo": f"{MAX_UPLOAD_SIZE/1024/1024:.1f}MB",
        "endpoints": {
            "documentacao": "/docs",
            "health": "/health",
            "api": "/api/*"
        }
    }

# ============================================
# INICIALIZAÇÃO
# ============================================

if __name__ == "__main__":
    import uvicorn
    
    logger.info("iniciando_aplicacao", 
               versao="2.0.1",
               limite_importacao=MAX_RECORDS_PER_IMPORT)
    
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8000,
        reload=False,  # Desabilitar reload em produção
        log_level="info",
        access_log=True
    )
    