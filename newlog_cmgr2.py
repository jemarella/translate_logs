import pymssql
import pandas as pd
import xml.etree.ElementTree as ET
import os
import logging
from logging.handlers import RotatingFileHandler
import json
import datetime

class ConfigFile(Exception):
    pass
class ShapeError(Exception):
    pass
class DBError(Exception):
    pass
class NoChanges(Exception):
    pass

def read_xml_values(element, row_data,is_role,count_permissions):

    counter = count_permissions

    for child in element:
        if child.text:
            tag_child = child.tag
            if element.tag == 'Permission' and is_role == True:
                if tag_child == 'ID':
                    tag_child = 'PermissionID'
                tag_child = tag_child + str(counter)
            row_data[tag_child] = child.text 
        else:
            if element.tag == 'Permissions' and is_role == True:
                counter = counter + 1

        read_xml_values(child,row_data,is_role,counter)

def setup_logger(log_file):
    """Sets up a logger with a file handler and a rotating file handler.

    Args:
        log_file: The path to the log file.
    """
    logger = logging.getLogger(__name__)
    logger.setLevel(logging.INFO)

    # Create a formatter
    formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')

    # Create a file handler
    file_handler = logging.FileHandler(log_file, mode='a')
    file_handler.setFormatter(formatter)

    # Create a rotating file handler
    rotating_file_handler = RotatingFileHandler(log_file, maxBytes=3 * 1024 * 1024, backupCount=5,mode='a')
    rotating_file_handler.setFormatter(formatter)

    # Add handlers to the logger
    #logger.addHandler(file_handler)  We prefer rotating format
    logger.addHandler(rotating_file_handler)

    return logger

def connect_to_ctrlmgr(s_server,s_user,s_pwd,s_db,slogger):
    try:
        conn = pymssql.connect(server=s_server,user=s_user,password=s_pwd,database=s_db) 
        slogger.info (f"Connected to Database")
        return conn
    except pymssql.Error as e:
        slogger.error(f"Error connecting to database when using {s_server} {s_user} {s_db}: {e}")
        return None

def execute_query(conn, query):
    cursor = conn.cursor()
    cursor.execute(query)
    data = cursor.fetchall()
    column_names = [column[0] for column in cursor.description]
    cursor.close()
    
    df_table = pd.DataFrame(data, columns=column_names)

    return df_table

try:

    logger = setup_logger("./newlog_cmgr.log")
    config_filen = './newlog_cmgr.json'

    #----- Inicio

    if os.path.isfile(config_filen):
        with open(config_filen, 'r') as f:
            config = json.load(f)
            s_server = config['database']['server']
            s_user = config['database']['user']
            s_pwd = config['database']['password']
            s_db = config['database']['database']
            fprev_data = config['files']['file_prev_data']
            fauditdb_data = config['files']['file_auditdb']
            file_new_logt = config['files']['file_new_logt']
            vals_to_show = config['vals_to_show']
    else:
        #logger.error ("Can't continue")
        raise ConfigFile ()

    #conn_db = connect_to_ctrlmgr(s_server,s_user,s_pwd,s_db,logger)

    #if conn_db == None:
    #    raise DBError
    
    qry_auditlog = f"""SELECT * FROM Audit_Log_Service WHERE Insert_Date >= CONVERT(DateTime, DATEDIFF(DAY, 0, GETDATE())) 
                    ORDER BY Insert_Date DESC"""
    
    #df_audit = execute_query (conn_db,qry_auditlog)
    #df_audit = df_audit.sort_values (by='ID')

    #conn_db.close()

    df_audit = pd.read_csv('audit_log_DB1.dat')
    df_audit = df_audit.sort_values (by='ID')

    logger.info (f"df_audit size; changes found in audit_log_service table {df_audit.shape}")
 
    if os.path.isfile(fprev_data):
        df_entry=pd.read_csv(fprev_data)
        logger.info (f"Reading previous data, df_entry log size {df_entry.shape}")
    else:
        logger.info (f"There's no previous data")
        df_entry = pd.DataFrame()

    date_forlog = datetime.datetime.now()
    date_forlog_str = date_forlog.strftime("_%m_%d_%Y.log")
    file_new_logt = file_new_logt + date_forlog_str

    if len(df_audit) == 0:
        with open (file_new_logt,'w') as f_out:
            f_out.write(f"No changes")
            f_out.close
        raise NoChanges
    
    if os.path.isfile(fauditdb_data):
        df_audit.to_csv (fauditdb_data,mode='a',header=False, index=False) #Save database information in file append
    else:
        df_audit.to_csv (fauditdb_data,index=False) #Save database information in file

    df_audit = df_audit.rename(columns={'ID':'ID_Main'})   
    df_audit = df_audit.fillna('0')

    word_for_audit = 'NAV360'
    df_audit_filter = df_audit[df_audit['Insert_Source'].astype(str).str.contains(word_for_audit)]
    df_audit_filter = df_audit_filter[df_audit_filter['AgentIdXml'].astype(str) != '0'] #remove those without agentid 

    df_audit_filter.loc[:,'Qualifier'] = df_audit_filter['Qualifier'].astype(int) #Si no lo convertimos a integer lo toma como float

    data=[]
    for index, row in df_audit_filter.iterrows():
        if row['Insert_Source'] != 'NAV360':
           continue
      
        is_role = False
        if row['Object_Name'] == 'RoleExtended':
            is_role = True

        root=ET.fromstring (row['Object_XML'])

        # Extract column names and values
        row_data = {}
        row_data['ID_Main'] = row['ID_Main']
        read_xml_values (root,row_data,is_role,0)

        if 'ID' not in row_data: # when column 'ID' doesn't exist
            row_data['ID'] = '0'

        if is_role and row_data['ID'] == '0': #for delete <ID> is 0
            row_data['ID'] = row['Qualifier']

        data.append(row_data)

    df_user = pd.DataFrame(data)
    df_user = df_user.fillna('0') #ponemos cero a todos los nulos

    logger.info (f"Before merging df_user and df_audit_filter")
    logger.info (f"Data frame df_user log size {df_user.shape}")
    
    df_user = df_user.merge(df_audit_filter, on='ID_Main').sort_values(by=['ID_Main'])

    logger.info (f"After merging df_user and df_audit_filter")
    logger.info (f"Data frame df_audit_filter log size {df_audit_filter.shape}")
    logger.info (f"Data frame df_user log size {df_user.shape}")

    df_user.loc[(df_user['Object_Name'] == 'RoleExtended') & (df_user['Command'] == 'DELETE'), 'Qualifier'] = df_user['ID'].astype(int)
    df_user = df_user.sort_values (by='ID_Main')

    logger.info (f"Data frame df_user log size after evaluating DELETE events {df_user.shape}")

    #df_user_del_cols = df_user.drop (columns=['ID_Main','msrepl_tran_version']) # in case we decide insert-date is reason for not drop
    df_user_del_cols = df_user.drop (columns=['ID_Main','msrepl_tran_version','Insert_Date','Execute_Date'])
    duplicate_rows = df_user_del_cols.duplicated()
    df_user_dup = df_user[duplicate_rows]

    if len (df_user_dup) > 0: 
       logger.info (f"Duplicated Rows..Removing {df_user_dup.shape}")
       logger.info (df_user_dup[['ID_Main','ID','Object_Name','Command','Qualifier']])
       df_user = df_user[~duplicate_rows] #really remove from df_user

    df_save = df_user [df_user['Command'] == 'SAVE'].sort_values(by=['ID_Main','Qualifier'])
    df_save_last = df_save.groupby('Qualifier',as_index=False).last()
    df_save_last.to_csv(fprev_data, index=False)

    with open(file_new_logt, 'w') as f_out:
        f_out.close()

    logger.info (f"Number of NA values for df_user {len (df_user.isna())}")


    df_results = df_user.groupby(['ID_Main','Qualifier'],as_index=False).first() 
    print (df_results[['ID_Main','userId','Qualifier','AgentIdXml']])
    print (df_results)

    previous_row = pd.DataFrame
    with open(file_new_logt, 'a') as f_out:
        
        for ii in range(0, len(df_user)):
        
            current_row = df_user.iloc[ii]
            current_user = current_row['Qualifier']
            found_entry = False

            tag_object = current_row['Object_Name']
            is_role = False

            if tag_object == 'RoleExtended':
                is_role = True
                tag_object = 'Role'
            if tag_object == 'U':
                tag_object = 'User'

            for yy in range(0, len(df_entry)):  # Encontrar un evento del proceso anterios para tomarlo como inicio
                if df_entry.iloc[yy]['Qualifier'] == current_user:
                    previous_row = df_entry.iloc[yy]
                    df_entry = df_entry[df_entry['Qualifier'] != current_user]
                    found_entry = True
                    break
            
            if not found_entry and ii > 0:  #Dado que no encontramos un evento de inicio, se busca dentro del archivo actual
                xx = ii - 1
                previous_row = df_user.iloc[xx]

                while current_row['Qualifier'] != previous_row['Qualifier']:  #Logramos encontrar un renglón previo?
                    xx = xx - 1
                    if xx < 0:
                        break 
                    previous_row = df_user.iloc[xx]
            
                if current_row['Qualifier'] == previous_row['Qualifier']: #Lo enmcontramos buscando hacia arriba hasta el renglon 0?
                    found_entry = True

            if found_entry:    #Sí se encontró en evento con el mismo ID (usuario/role) 
                for index_2, value in current_row.items():
                    if index_2 in ('ID_Main','Insert_Date','Execute_Date','Object_XML','msrepl_tran_version'):
                        continue
                    #if is_role & ('ApplicationId' in index_2 or 'Selected' in index_2 or 'Order' in index_2): #columnas de los permisos de rol que no estamos interasados
                    #   continue

                    if is_role and 'Command' not in index_2 and 'PermissionID' not in index_2: #columnas de los permisos de rol que estamos interasados
                        continue

                    if index_2 not in vals_to_show and len(vals_to_show) > 0:  #Show only fileds customized in config file
                        continue

                    if str(value) != str(previous_row[index_2]):  #Se comparan los valores del evento previo y se indica que fue lo que cambió
                        f_out.write(str(current_row['Insert_Date']) + ' ' + str(current_row['Execute_Date']))
                        f_out.write(f" Event ID {current_row['ID_Main']} vs Prev ID {previous_row['ID_Main']}")
                        f_out.write(f" {tag_object} Update {current_row['Qualifier']}")
                        f_out.write(f" Command: {current_row['Object_Name']} {current_row['Command']}")
                        f_out.write(f" {tag_object} Changed on column {index_2}")
                        f_out.write(f" from: {previous_row[index_2]}")
                        f_out.write(f" to: {value}")
                        f_out.write(f" by: {current_row['User_Name']} \n")

            else: #No hay evento previo para el ID
                tag_command = current_row['Command']
                if  tag_command== 'SAVE': #El ID (usuario/role) no existia , se asume que es nuevo y se está adicionando
                    tag_command = 'ADDED'
            
                val_name = current_row['firstName']
                val_last = current_row['lastName']
                val_group = current_row['groupName']
                tag_name = 'FirstName'
                tag_last = 'LastName'
                tag_group = 'GroupName'

                if tag_object == 'Role':
                    val_name = current_row['Name']
                    val_last = current_row['Description']
                    val_group = current_row['UsersAssignedTotalNumber']
                    tag_name = 'Name'
                    tag_last = 'Description'
                    tag_group = 'Users Assigned'

                if tag_name not in vals_to_show and len(vals_to_show) > 0: #Show only fileds customized in config file
                    continue

                f_out.write(str(current_row['Insert_Date']) + ' ' + str(current_row['Execute_Date']))
                f_out.write(f" {tag_object} unknown {current_row['Qualifier']}")
                f_out.write(f" Event ID {current_row['ID_Main']} vs Prev ID - None")
                f_out.write(f" Command: {current_row['Object_Name']} {tag_command}")
                f_out.write(f" Current Values {tag_name}: {val_name}")
                f_out.write(f" {tag_last}: {val_last}")
                f_out.write(f" {tag_group}: {val_group}") 
                f_out.write(f" by: {current_row['User_Name']} \n")

        f_out.close()

except ConfigFile as e:
    logger.error ("Can't continue without config file, create Config File or --Contact Support")

except ShapeError as e:
    logger.error ("Shapes for CMS and previous data not compatible, --Contact Support")

except DBError as e:
    logger.error ("Error when connecting to Database, --Contact Support")

except NoChanges as e:
    logger.info ("Ending gracefully, no changes to report")

except Exception as e:
    logger.error(f"{e} --Contact Support",exc_info=True)
    
finally:
    logger.info (f"Iteraction ended")
    # Remove the file handler to close the log file
    handlers = logger.handlers[:] 
    for handler in handlers:
        logger.removeHandler(handler)
        handler.close() 
